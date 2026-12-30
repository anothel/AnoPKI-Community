// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/anothel/anopki/service/internal/corecli"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/httpapi"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"github.com/anothel/anopki/service/internal/observability"
	"github.com/anothel/anopki/service/internal/store"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	defaultAddr     = "127.0.0.1:8080"
	defaultDBDriver = "sqlite"
	defaultDBDSN    = "anopki.db"
	defaultCoreBin  = "anopki-core"

	defaultOutboxEnabled   = true
	defaultOutboxInterval  = 5 * time.Second
	defaultOutboxBatchSize = 10

	defaultExpirationScanEnabled       = false
	defaultExpirationScanInterval      = time.Hour
	defaultExpirationScanWarningWindow = 30 * 24 * time.Hour
	defaultExpirationScanBatchSize     = 100

	defaultBootstrapAPIKeyName  = "bootstrap"
	defaultBootstrapAPIKeyActor = "bootstrap"

	defaultACMESmokeValidity     = 24 * time.Hour
	defaultACMESmokeIssuerKeyRef = ".tmp/acme-smoke/acme-smoke-issuer.key"

	productionEnv                   = "production"
	minProductionBootstrapKeyLength = 32
	defaultServiceVersion           = "dev"
	defaultServiceCommit            = "unknown"
	defaultServiceBuildTime         = "unknown"
	defaultShutdownTimeout          = 10 * time.Second
	defaultCleanupTimeout           = 5 * time.Second
	defaultCoreMetadataTimeout      = 5 * time.Second
)

var (
	serviceVersion     = defaultServiceVersion
	serviceCommit      = defaultServiceCommit
	serviceBuildTime   = defaultServiceBuildTime
	serviceBuildNumber = "0"
)

type outboxConfig struct {
	Enabled   bool
	Interval  time.Duration
	BatchSize int
}

type expirationScanConfig struct {
	Enabled       bool
	Interval      time.Duration
	WarningWindow time.Duration
	BatchSize     int
}

type acmeHTTP01VerifierConfig struct {
	BaseURL       string
	PrivateRanges []netip.Prefix
}

type acmeDefaultsConfig struct {
	BootstrapDefaults bool
	ValidityPeriod    time.Duration
	IssuerKeyRef      string
	// Set by the operator for orders from standard ACME clients.
	IdentityID string
	IssuerID   string
	ProfileID  string
}

type acmeNonceConfig struct {
	Store string
}

type publicTLSConfig struct {
	MaxValidity              time.Duration
	CAAIssuerDomain          string
	CAAAccountURI            string
	CAAValidationMethod      string
	CAAResolver              string
	CAALookupTimeout         time.Duration
	AllowDNSSECIndeterminate bool
}

type authConfig struct {
	HTTP                 httpapi.AuthConfig
	BootstrapAPIKey      string
	BootstrapAPIKeyName  string
	BootstrapAPIKeyActor string
	APIKeyPepper         string
}

type operationalConfig struct {
	Version           string
	Commit            string
	BuildTime         string
	StartedAt         time.Time
	Ready             func(context.Context) error
	Backend           corecli.BackendInfo
	KeyProviderPolicy keyProviderPolicyMetadata
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	return runWithRenewal59(startupVerifier59())
}

// A trusted internal caller must attest to the exact database and its
// provisioned ledger before the keyed handler can be installed. The default build
// supplies no verifier and therefore preserves legacy routing.
type verifyLedger59 func(context.Context, *sql.DB, string) error

func serverForRenewal59(ctx context.Context, svc *lifecycle.Service, auth httpapi.AuthConfig, acme httpapi.ACMEConfig, db *sql.DB, driver string, verify verifyLedger59) (*httpapi.Server, error) {
	if verify == nil {
		return httpapi.NewWithAuthAndACME(svc, auth, acme), nil
	}
	if svc == nil || auth.Mode != httpapi.AuthModeAPIKey || db == nil || (driver != "pgx" && driver != "sqlite") {
		return nil, fmt.Errorf("keyed renewal requires API key authentication and a supported store")
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := checkLedger59(probe, db, driver, verify); err != nil {
		return nil, err
	}
	return httpapi.NewWithKeyedRenewal(svc, auth, acme, nil)
}

func runWithRenewal59(verify verifyLedger59) (result error) {
	startedAt := time.Now().UTC()
	rootCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	addr := envOrDefault("ANOPKI_ADDR", defaultAddr)
	dbDriver := envOrDefault("ANOPKI_DB_DRIVER", defaultDBDriver)
	dbDSN := envOrDefault("ANOPKI_DB_DSN", defaultDBDSN)
	coreBin := envOrDefault("ANOPKI_CORE_BIN", defaultCoreBin)
	authCfg, err := loadAuthConfig()
	if err != nil {
		return fmt.Errorf("load auth config: %w", err)
	}
	productionFileKeys, err := loadProductionFileKeyOptIn(os.Getenv("ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION"), runtime.GOOS)
	if err != nil {
		return fmt.Errorf("load key provider config: %w", err)
	}
	outboxCfg, err := loadOutboxConfig()
	if err != nil {
		return fmt.Errorf("load outbox config: %w", err)
	}
	expirationScanCfg, err := loadExpirationScanConfig()
	if err != nil {
		return fmt.Errorf("load expiration scan config: %w", err)
	}
	acmeHTTP01VerifierCfg, err := loadACMEHTTP01VerifierConfig()
	if err != nil {
		return fmt.Errorf("load ACME HTTP-01 verifier config: %w", err)
	}
	acmeDefaultsCfg, err := loadACMEDefaultsConfig()
	if err != nil {
		return fmt.Errorf("load ACME defaults config: %w", err)
	}
	acmeNonceCfg, err := loadACMENonceConfig()
	if err != nil {
		return fmt.Errorf("load ACME nonce config: %w", err)
	}
	publicTLSCfg, err := loadPublicTLSConfig()
	if err != nil {
		return fmt.Errorf("load public TLS config: %w", err)
	}

	coreRunner := corecli.Runner{Bin: coreBin}
	metadataCtx, cancelMetadata := context.WithTimeout(rootCtx, defaultCoreMetadataTimeout)
	backendInfo, err := coreRunner.BackendInfo(metadataCtx)
	cancelMetadata()
	if err != nil {
		return fmt.Errorf("load core backend metadata: %w", err)
	}

	db, err := sql.Open(dbDriver, dbDSN)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { result = closeAfterDrain(db, result) }()

	if err := observeOperation("db", "migration", func() error {
		if verify != nil {
			if authCfg.HTTP.Mode != httpapi.AuthModeAPIKey {
				return fmt.Errorf("keyed renewal requires API key authentication")
			}
			probe, cancel := context.WithTimeout(rootCtx, 10*time.Second)
			defer cancel()
			return checkLedger59(probe, db, dbDriver, verify)
		}
		return store.ApplyInitialMigration(rootCtx, db, dbDriver)
	}); err != nil {
		return fmt.Errorf("apply database migration: %w", err)
	}

	repo := store.NewSQLStore(db)
	acmeHTTP01Verifier, err := lifecycle.NewACMEHTTP01Verifier(acmeHTTP01VerifierCfg.BaseURL, acmeHTTP01VerifierCfg.PrivateRanges...)
	if err != nil {
		return fmt.Errorf("create ACME HTTP-01 verifier: %w", err)
	}
	svc := lifecycle.NewWithACMEHTTP01VerifierAndAPIKeyPepper(repo, coreRunner, lifecycle.RealClock{}, lifecycle.UUIDGenerator{}, acmeHTTP01Verifier, authCfg.APIKeyPepper)
	if isProductionEnv(os.Getenv("ANOPKI_ENV")) {
		svc.EnableProductionPolicy()
	}
	if productionFileKeys {
		svc.AllowProductionFileKeys()
		logStructured(log.Printf, "key_provider.production_file_keys_allowed", map[string]any{
			"warning": "signing keys are exportable files on this host",
		})
	}
	if publicTLSCfg.MaxValidity > 0 {
		if err := svc.SetPublicTLSMaxValidity(publicTLSCfg.MaxValidity); err != nil {
			return fmt.Errorf("set public TLS max validity: %w", err)
		}
	}
	if publicTLSCfg.CAAIssuerDomain != "" {
		lookup, err := lifecycle.NewDNSCAALookup(publicTLSCfg.CAAResolver, publicTLSCfg.CAALookupTimeout)
		if err != nil {
			return fmt.Errorf("create public TLS CAA lookup: %w", err)
		}
		if err := svc.SetPublicTLSCAAPolicy(lifecycle.PublicTLSCAAPolicy{
			IssuerDomain:             publicTLSCfg.CAAIssuerDomain,
			AccountURI:               publicTLSCfg.CAAAccountURI,
			ValidationMethod:         publicTLSCfg.CAAValidationMethod,
			AllowDNSSECIndeterminate: publicTLSCfg.AllowDNSSECIndeterminate,
			Lookup:                   lookup,
		}); err != nil {
			return fmt.Errorf("set public TLS CAA policy: %w", err)
		}
	}
	if acmeHTTP01VerifierCfg.BaseURL != "" {
		logStructured(log.Printf, "acme_http01_override.enabled", map[string]any{"base_url": acmeHTTP01VerifierCfg.BaseURL})
	}
	if authCfg.BootstrapAPIKey != "" {
		key, err := svc.EnsureAPIKey(rootCtx, "system", lifecycle.EnsureAPIKeyRequest{
			Name:  authCfg.BootstrapAPIKeyName,
			Token: authCfg.BootstrapAPIKey,
			Actor: authCfg.BootstrapAPIKeyActor,
		})
		if err != nil {
			return fmt.Errorf("bootstrap api key: %w", err)
		}
		logStructured(log.Printf, "bootstrap_api_key.ready", map[string]any{"id": key.ID, "name": key.Name, "actor": key.Actor})
	}
	acmeHTTPConfig := httpapi.ACMEConfig{FixedDefaults: isProductionEnv(os.Getenv("ANOPKI_ENV"))}
	if len(acmeHTTP01VerifierCfg.PrivateRanges) != 0 {
		logStructured(log.Printf, "acme_http01_private_ranges.enabled", map[string]any{"ranges": acmeHTTP01VerifierCfg.PrivateRanges})
	}
	if acmeDefaultsCfg.BootstrapDefaults {
		acmeHTTPConfig, err = bootstrapACMEDefaults(rootCtx, svc, acmeDefaultsCfg.ValidityPeriod, acmeDefaultsCfg.IssuerKeyRef)
		if err != nil {
			return fmt.Errorf("bootstrap ACME defaults: %w", err)
		}
		logStructured(log.Printf, "acme_defaults.ready", map[string]any{
			"identity_id": acmeHTTPConfig.DefaultIdentityID,
			"issuer_id":   acmeHTTPConfig.DefaultIssuerID,
			"profile_id":  acmeHTTPConfig.DefaultCertificateProfileID,
			"validity":    acmeHTTPConfig.DefaultValidityPeriod.String(),
		})
	}
	if acmeDefaultsCfg.IssuerID != "" {
		if err := svc.ValidateACMEOrderDefaults(rootCtx, acmeDefaultsCfg.IdentityID, acmeDefaultsCfg.IssuerID, acmeDefaultsCfg.ProfileID, acmeDefaultsCfg.ValidityPeriod); err != nil {
			return fmt.Errorf("check ACME order defaults: %w", err)
		}
		acmeHTTPConfig = httpapi.ACMEConfig{
			DefaultIdentityID:           acmeDefaultsCfg.IdentityID,
			DefaultIssuerID:             acmeDefaultsCfg.IssuerID,
			DefaultCertificateProfileID: acmeDefaultsCfg.ProfileID,
			DefaultValidityPeriod:       acmeDefaultsCfg.ValidityPeriod,
			FixedDefaults:               true,
		}
		logStructured(log.Printf, "acme_orders.enabled", map[string]any{
			"identity_id": acmeDefaultsCfg.IdentityID,
			"issuer_id":   acmeDefaultsCfg.IssuerID,
			"profile_id":  acmeDefaultsCfg.ProfileID,
			"validity":    acmeDefaultsCfg.ValidityPeriod.String(),
		})
	}
	if acmeNonceCfg.Store == "sql" {
		acmeHTTPConfig.NonceStore = httpapi.NewSQLACMENonceStore(db, dbDriver)
		logStructured(log.Printf, "acme_nonce_store.enabled", map[string]any{"store": "sql"})
	}
	server, err := serverForRenewal59(rootCtx, svc, authCfg.HTTP, acmeHTTPConfig, db, dbDriver, verify)
	if err != nil {
		return err
	}
	var workers []func(context.Context)
	if outboxCfg.Enabled {
		webhookHandler := lifecycle.NewWebhookOutboxHandler(repo, nil)
		dispatcher := lifecycle.NewOutboxDispatcher(repo, lifecycle.NewLifecycleOutboxHandlerWithWebhook(webhookHandler), lifecycle.RealClock{}, lifecycle.UUIDGenerator{})
		worker := lifecycle.NewOutboxWorker(dispatcher, outboxCfg.Interval, outboxCfg.BatchSize, log.Printf)
		workers = append(workers, worker.Run)
		logStructured(log.Printf, "outbox_worker.enabled", map[string]any{"interval": outboxCfg.Interval.String(), "batch": outboxCfg.BatchSize})
	}
	if expirationScanCfg.Enabled {
		worker := lifecycle.NewExpirationScanWorker(svc, expirationScanCfg.Interval, expirationScanCfg.WarningWindow, expirationScanCfg.BatchSize, log.Printf)
		workers = append(workers, worker.Run)
		logStructured(log.Printf, "expiration_scan_worker.enabled", map[string]any{
			"interval":       expirationScanCfg.Interval.String(),
			"warning_window": expirationScanCfg.WarningWindow.String(),
			"batch":          expirationScanCfg.BatchSize,
		})
	}
	handler := newOperationalHandler(server, operationalConfig{
		Version:           serviceVersion,
		Commit:            serviceCommit,
		BuildTime:         serviceBuildTime,
		StartedAt:         startedAt,
		Ready:             serviceReadiness59(db, dbDriver, repo, coreBin, productionFileKeys, verify),
		Backend:           backendInfo,
		KeyProviderPolicy: communityKeyProviderPolicyMetadata(productionFileKeys),
	})

	logServiceListening(log.Printf, addr, serviceVersion, serviceBuildNumber)
	httpServer := newHTTPServer(addr, handler)
	return serveAndDrain(rootCtx, httpServer, httpServer.ListenAndServe, workers, defaultShutdownTimeout, defaultCleanupTimeout)
}

var errCleanupDeadline = errors.New("HTTP handlers or workers exceeded cleanup deadline")

func closeAfterDrain(db *sql.DB, result error) error {
	// main exits nonzero on an incomplete drain. Leave the pool to process
	// teardown rather than close it under active handlers or workers.
	if errors.Is(result, errCleanupDeadline) {
		return result
	}
	if err := db.Close(); err != nil {
		return errors.Join(result, fmt.Errorf("close database: %w", err))
	}
	return result
}

// serveAndDrain owns the workers and requests that may still use the database.
// The signal stops background work immediately, but in-flight handlers retain
// their normal request context until graceful HTTP shutdown ends.
func serveAndDrain(ctx context.Context, srv *http.Server, serve func() error, workers []func(context.Context), grace, cleanup time.Duration) error {
	workerCtx, stopWorkers := context.WithCancel(ctx)
	defer stopWorkers()
	requestCtx, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	srv.BaseContext = func(net.Listener) context.Context { return requestCtx }

	var active sync.WaitGroup
	var gate sync.Mutex
	closed := false
	handler := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A connection accepted before Close may enter ServeHTTP later.
		// Serialize admission against the final Wait, including listen errors.
		gate.Lock()
		if closed {
			gate.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		active.Add(1)
		gate.Unlock()
		defer active.Done()
		handler.ServeHTTP(w, r)
	})
	for _, worker := range workers {
		active.Go(func() { worker(workerCtx) })
	}

	err := runServerUntilShutdown(ctx, serve, srv.Shutdown, grace, log.Printf)
	gate.Lock()
	closed = true
	gate.Unlock()
	stopWorkers()
	if err != nil {
		// Close the client connection before cancellation can unblock the
		// handler and let it write a response after the grace deadline.
		err = errors.Join(fmt.Errorf("serve HTTP: %w", err), srv.Close())
	}
	cancelRequests()

	// Server.Close does not wait for handlers. In particular, Core's
	// CommandContext must finish Wait after cancellation before we can exit.
	drained := make(chan struct{})
	go func() {
		active.Wait()
		close(drained)
	}()
	timer := time.NewTimer(cleanup)
	defer timer.Stop()
	select {
	case <-drained:
		return err
	case <-timer.C:
		return errors.Join(err, errCleanupDeadline)
	}
}

var buildVersionPattern = regexp.MustCompile(`^((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func logServiceListening(logf func(string, ...any), addr, version, number string) {
	fields := map[string]any{"addr": addr}
	// A local build uses zero. Keep prerelease labels on the public version only.
	base := buildVersionPattern.FindStringSubmatch(version)
	if n, err := strconv.ParseUint(number, 10, 64); err == nil && strconv.FormatUint(n, 10) == number && base != nil {
		fields["internal_version"] = base[1] + "." + number
	}
	logStructured(logf, "service.listening", fields)
}

func logStructured(logf func(string, ...any), event string, fields map[string]any) {
	record := make(map[string]any, len(fields)+1)
	record["event"] = event
	for key, value := range fields {
		if isSecretLogField(key) {
			record[key] = "[redacted]"
			continue
		}
		record[key] = value
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		logf(`{"event":"log_encode_failed"}`)
		return
	}
	logf("%s", encoded)
}

func isSecretLogField(key string) bool {
	key = strings.ToLower(key)
	return strings.Contains(key, "secret") ||
		strings.Contains(key, "token") ||
		strings.Contains(key, "password") ||
		strings.Contains(key, "pepper") ||
		strings.Contains(key, "private_key")
}

func checkLedger59(ctx context.Context, db *sql.DB, driver string, verify verifyLedger59) error {
	if verify == nil || ctx.Err() != nil || verify(ctx, db, driver) != nil || !store.ReadableLedger59(ctx, db, driver) || ctx.Err() != nil {
		return fmt.Errorf("renewal ledger unavailable")
	}
	return nil
}

func newServiceReadinessCheck(db *sql.DB, driver string, repo store.Repository, coreBin string, productionFileKeys bool) func(context.Context) error {
	return serviceReadiness59(db, driver, repo, coreBin, productionFileKeys, nil)
}

func serviceReadiness59(db *sql.DB, driver string, repo store.Repository, coreBin string, productionFileKeys bool, verify verifyLedger59) func(context.Context) error {
	keyPolicy := keyRefReadinessPolicy{
		Production:            isProductionEnv(os.Getenv("ANOPKI_ENV")),
		AllowFileInProduction: productionFileKeys,
	}
	readyDB := databaseReadiness59(db, driver, verify)
	return func(ctx context.Context) error {
		if err := readyDB(ctx); err != nil {
			return err
		}
		if err := checkCoreCLI(coreBin); err != nil {
			return err
		}
		return checkActiveKeyRefs(ctx, repo, keyPolicy)
	}
}

func newDatabaseReadinessCheck(db *sql.DB, driver string) func(context.Context) error {
	return databaseReadiness59(db, driver, nil)
}
func databaseReadiness59(db *sql.DB, driver string, verify verifyLedger59) func(context.Context) error {
	return func(ctx context.Context) error {
		return observeOperation("db", "readiness", func() error {
			readyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := db.PingContext(readyCtx); err != nil {
				return err
			}
			if err := store.CheckInitialMigration(readyCtx, db, driver); err != nil {
				return err
			}
			if verify != nil {
				return checkLedger59(readyCtx, db, driver, verify)
			}
			return nil
		})
	}
}

func checkCoreCLI(bin string) error {
	return observeOperation("core_cli", "readiness", func() error {
		return checkCoreCLIAvailable(bin)
	})
}

func observeOperation(boundary string, operation string, fn func() error) error {
	start := time.Now()
	err := fn()
	observability.ObserveOperation(boundary, operation, start, err)
	return err
}

func checkCoreCLIAvailable(bin string) error {
	if strings.TrimSpace(bin) == "" {
		bin = defaultCoreBin
	}
	if strings.ContainsAny(bin, `/\`) || filepath.IsAbs(bin) {
		if _, err := os.Stat(bin); err != nil {
			return fmt.Errorf("core CLI unavailable: %w", err)
		}
		return nil
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("core CLI unavailable: %w", err)
	}
	return nil
}

func checkActiveKeyRefs(ctx context.Context, repo store.Repository, keyPolicy keyRefReadinessPolicy) error {
	issuers, err := repo.ListIssuers(ctx)
	if err != nil {
		return err
	}
	for _, issuer := range issuers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if issuer.Status != domain.IssuerActive {
			continue
		}
		if err := checkReadableKeyRef(issuer.KeyRef, keyPolicy); err != nil {
			return fmt.Errorf("issuer key ref unavailable: %w", err)
		}
		responders, err := repo.ListOCSPRespondersByIssuer(ctx, issuer.ID)
		if err != nil {
			return err
		}
		for _, responder := range responders {
			if responder.Status != domain.OCSPResponderActive {
				continue
			}
			if err := checkReadableKeyRef(responder.KeyRef, keyPolicy); err != nil {
				return fmt.Errorf("ocsp responder key ref unavailable: %w", err)
			}
		}
	}
	return nil
}

func runServerUntilShutdown(ctx context.Context, serve func() error, shutdown func(context.Context) error, timeout time.Duration, logf func(string, ...any)) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- serve()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		if logf != nil {
			logf("AnoPKI service shutting down")
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := shutdown(shutdownCtx); err != nil {
			return err
		}
		select {
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-shutdownCtx.Done():
			return shutdownCtx.Err()
		}
	}
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func newOperationalHandler(next http.Handler, cfg operationalConfig) http.Handler {
	if cfg.Version == "" {
		cfg.Version = defaultServiceVersion
	}
	if cfg.Commit == "" {
		cfg.Commit = defaultServiceCommit
	}
	if cfg.BuildTime == "" {
		cfg.BuildTime = defaultServiceBuildTime
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now().UTC()
	}
	if cfg.Ready == nil {
		cfg.Ready = func(context.Context) error { return nil }
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeOperationalJSON(w, http.StatusOK, map[string]any{
			"status":     "ok",
			"started_at": cfg.StartedAt.Format(time.RFC3339Nano),
		})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if cfg.Ready(r.Context()) != nil {
			writeOperationalJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not_ready",
				"error":  "readiness check failed",
			})
			return
		}
		writeOperationalJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
		})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		writeOperationalJSON(w, http.StatusOK, map[string]any{
			"service":             "anopki-service",
			"version":             cfg.Version,
			"commit":              cfg.Commit,
			"build_time":          cfg.BuildTime,
			"backend":             cfg.Backend,
			"key_provider_policy": cfg.KeyProviderPolicy,
		})
	})
	mux.Handle("/", next)
	return mux
}

func writeOperationalJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func envOrDefault(name string, fallback string) string {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	return value
}

func loadAuthConfig() (authConfig, error) {
	modeValue := strings.TrimSpace(envOrDefault("ANOPKI_AUTH_MODE", string(httpapi.AuthModeDev)))
	mode := httpapi.AuthMode(modeValue)
	switch mode {
	case httpapi.AuthModeDev, httpapi.AuthModeAPIKey:
	default:
		return authConfig{}, fmt.Errorf("ANOPKI_AUTH_MODE must be %q or %q", httpapi.AuthModeDev, httpapi.AuthModeAPIKey)
	}

	bootstrapAPIKey := os.Getenv("ANOPKI_BOOTSTRAP_API_KEY")
	apiKeyPepper := os.Getenv("ANOPKI_API_KEY_PEPPER")
	trustedProxies, err := parseTrustedProxiesEnv("ANOPKI_TRUSTED_PROXIES")
	if err != nil {
		return authConfig{}, err
	}
	if err := validateProductionAuthConfig(os.Getenv("ANOPKI_ENV"), mode, bootstrapAPIKey, apiKeyPepper); err != nil {
		return authConfig{}, err
	}

	return authConfig{
		HTTP: httpapi.AuthConfig{
			Mode:           mode,
			TrustedProxies: trustedProxies,
		},
		BootstrapAPIKey:      bootstrapAPIKey,
		BootstrapAPIKeyName:  envOrDefault("ANOPKI_BOOTSTRAP_API_KEY_NAME", defaultBootstrapAPIKeyName),
		BootstrapAPIKeyActor: envOrDefault("ANOPKI_BOOTSTRAP_API_KEY_ACTOR", defaultBootstrapAPIKeyActor),
		APIKeyPepper:         strings.TrimSpace(apiKeyPepper),
	}, nil
}

func parseTrustedProxiesEnv(name string) ([]netip.Prefix, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return nil, nil
	}
	values := strings.Split(raw, ",")
	proxies := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := parseTrustedProxy(value)
		if err != nil {
			return nil, fmt.Errorf("%s contains invalid proxy %q: %w", name, value, err)
		}
		proxies = append(proxies, prefix)
	}
	return proxies, nil
}

func parseTrustedProxy(value string) (netip.Prefix, error) {
	if strings.Contains(value, "/") {
		return netip.ParsePrefix(value)
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func validateProductionAuthConfig(env string, mode httpapi.AuthMode, bootstrapAPIKey string, apiKeyPepper string) error {
	if !isProductionEnv(env) {
		return nil
	}
	if mode == httpapi.AuthModeDev {
		return fmt.Errorf("ANOPKI_ENV=%s requires ANOPKI_AUTH_MODE=%q", productionEnv, httpapi.AuthModeAPIKey)
	}
	if isWeakProductionSecret(apiKeyPepper) {
		return fmt.Errorf("ANOPKI_API_KEY_PEPPER must be at least %d characters and not a common default in production", minProductionBootstrapKeyLength)
	}
	if bootstrapAPIKey != "" && isWeakProductionBootstrapAPIKey(bootstrapAPIKey) {
		return fmt.Errorf("ANOPKI_BOOTSTRAP_API_KEY must be at least %d characters and not a common default in production", minProductionBootstrapKeyLength)
	}
	return nil
}

func isProductionEnv(env string) bool {
	return strings.EqualFold(strings.TrimSpace(env), productionEnv)
}

func isWeakProductionBootstrapAPIKey(token string) bool {
	return isWeakProductionSecret(token)
}

func isWeakProductionSecret(token string) bool {
	trimmed := strings.TrimSpace(token)
	if len(trimmed) < minProductionBootstrapKeyLength {
		return true
	}
	if isSingleRepeatedRune(trimmed) {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "change-me", "changeme", "bootstrap", "bootstrap-token", "password", "secret", "admin", "anopki", "anopki-bootstrap":
		return true
	default:
		return false
	}
}

func isSingleRepeatedRune(value string) bool {
	var first rune
	for idx, current := range value {
		if idx == 0 {
			first = current
			continue
		}
		if current != first {
			return false
		}
	}
	return value != ""
}

func loadOutboxConfig() (outboxConfig, error) {
	enabled, err := parseBoolEnv("ANOPKI_OUTBOX_ENABLED", defaultOutboxEnabled)
	if err != nil {
		return outboxConfig{}, err
	}
	interval, err := parseDurationEnv("ANOPKI_OUTBOX_INTERVAL", defaultOutboxInterval)
	if err != nil {
		return outboxConfig{}, err
	}
	batchSize, err := parsePositiveIntEnv("ANOPKI_OUTBOX_BATCH_SIZE", defaultOutboxBatchSize)
	if err != nil {
		return outboxConfig{}, err
	}
	return outboxConfig{
		Enabled:   enabled,
		Interval:  interval,
		BatchSize: batchSize,
	}, nil
}

func loadExpirationScanConfig() (expirationScanConfig, error) {
	enabled, err := parseBoolEnv("ANOPKI_EXPIRATION_SCAN_ENABLED", defaultExpirationScanEnabled)
	if err != nil {
		return expirationScanConfig{}, err
	}
	interval, err := parseDurationEnv("ANOPKI_EXPIRATION_SCAN_INTERVAL", defaultExpirationScanInterval)
	if err != nil {
		return expirationScanConfig{}, err
	}
	warningWindow, err := parseNonNegativeDurationEnv("ANOPKI_EXPIRATION_WARNING_WINDOW", defaultExpirationScanWarningWindow)
	if err != nil {
		return expirationScanConfig{}, err
	}
	batchSize, err := parsePositiveIntEnv("ANOPKI_EXPIRATION_SCAN_BATCH_SIZE", defaultExpirationScanBatchSize)
	if err != nil {
		return expirationScanConfig{}, err
	}
	return expirationScanConfig{
		Enabled:       enabled,
		Interval:      interval,
		WarningWindow: warningWindow,
		BatchSize:     batchSize,
	}, nil
}

func loadPublicTLSConfig() (publicTLSConfig, error) {
	cfg := publicTLSConfig{
		CAAIssuerDomain:     strings.TrimSpace(os.Getenv("ANOPKI_PUBLIC_TLS_CAA_ISSUER_DOMAIN")),
		CAAAccountURI:       strings.TrimSpace(os.Getenv("ANOPKI_PUBLIC_TLS_CAA_ACCOUNT_URI")),
		CAAValidationMethod: strings.TrimSpace(envOrDefault("ANOPKI_PUBLIC_TLS_CAA_VALIDATION_METHOD", string(domain.ACMEChallengeHTTP01))),
		CAAResolver:         strings.TrimSpace(os.Getenv("ANOPKI_PUBLIC_TLS_CAA_RESOLVER")),
		CAALookupTimeout:    5 * time.Second,
	}
	value := strings.TrimSpace(os.Getenv("ANOPKI_PUBLIC_TLS_MAX_VALIDITY"))
	if value != "" {
		maxValidity, err := time.ParseDuration(value)
		if err != nil {
			return publicTLSConfig{}, fmt.Errorf("ANOPKI_PUBLIC_TLS_MAX_VALIDITY: %w", err)
		}
		if maxValidity <= 0 {
			return publicTLSConfig{}, fmt.Errorf("ANOPKI_PUBLIC_TLS_MAX_VALIDITY must be positive")
		}
		cfg.MaxValidity = maxValidity
	}
	timeoutValue := strings.TrimSpace(os.Getenv("ANOPKI_PUBLIC_TLS_CAA_LOOKUP_TIMEOUT"))
	if timeoutValue != "" {
		timeout, err := time.ParseDuration(timeoutValue)
		if err != nil {
			return publicTLSConfig{}, fmt.Errorf("ANOPKI_PUBLIC_TLS_CAA_LOOKUP_TIMEOUT: %w", err)
		}
		if timeout <= 0 {
			return publicTLSConfig{}, fmt.Errorf("ANOPKI_PUBLIC_TLS_CAA_LOOKUP_TIMEOUT must be positive")
		}
		cfg.CAALookupTimeout = timeout
	}
	allowIndeterminate, err := parseBoolEnv("ANOPKI_PUBLIC_TLS_CAA_ALLOW_DNSSEC_INDETERMINATE", false)
	if err != nil {
		return publicTLSConfig{}, err
	}
	cfg.AllowDNSSECIndeterminate = allowIndeterminate
	if cfg.CAAIssuerDomain != "" && (cfg.CAAResolver == "" || cfg.CAAValidationMethod == "") {
		return publicTLSConfig{}, fmt.Errorf("ANOPKI_PUBLIC_TLS_CAA_RESOLVER and ANOPKI_PUBLIC_TLS_CAA_VALIDATION_METHOD are required when ANOPKI_PUBLIC_TLS_CAA_ISSUER_DOMAIN is set")
	}
	return cfg, nil
}

func loadACMEHTTP01VerifierConfig() (acmeHTTP01VerifierConfig, error) {
	baseURL := strings.TrimSpace(os.Getenv("ANOPKI_ACME_HTTP01_BASE_URL"))
	if baseURL != "" {
		if isProductionEnv(os.Getenv("ANOPKI_ENV")) {
			return acmeHTTP01VerifierConfig{}, fmt.Errorf("ANOPKI_ACME_HTTP01_BASE_URL must be empty in production")
		}
		if _, err := lifecycle.NewACMEHTTP01Verifier(baseURL); err != nil {
			return acmeHTTP01VerifierConfig{}, fmt.Errorf("ANOPKI_ACME_HTTP01_BASE_URL: %w", err)
		}
	}
	privateRanges, err := lifecycle.ParseACMEHTTP01PrivateRanges(os.Getenv("ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES"))
	if err != nil {
		return acmeHTTP01VerifierConfig{}, fmt.Errorf("ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES: %w", err)
	}
	return acmeHTTP01VerifierConfig{BaseURL: baseURL, PrivateRanges: privateRanges}, nil
}

func loadACMEDefaultsConfig() (acmeDefaultsConfig, error) {
	bootstrap, err := parseBoolEnv("ANOPKI_ACME_BOOTSTRAP_DEFAULTS", false)
	if err != nil {
		return acmeDefaultsConfig{}, err
	}
	if bootstrap && isProductionEnv(os.Getenv("ANOPKI_ENV")) {
		return acmeDefaultsConfig{}, fmt.Errorf("ANOPKI_ACME_BOOTSTRAP_DEFAULTS must be false in production")
	}
	validity, err := parseDurationEnv("ANOPKI_ACME_DEFAULT_VALIDITY", defaultACMESmokeValidity)
	if err != nil {
		return acmeDefaultsConfig{}, err
	}
	identityID := strings.TrimSpace(os.Getenv("ANOPKI_ACME_IDENTITY_ID"))
	issuerID := strings.TrimSpace(os.Getenv("ANOPKI_ACME_ISSUER_ID"))
	profileID := strings.TrimSpace(os.Getenv("ANOPKI_ACME_PROFILE_ID"))
	configured := identityID != "" || issuerID != "" || profileID != ""
	if configured && (identityID == "" || issuerID == "" || profileID == "") {
		return acmeDefaultsConfig{}, fmt.Errorf("ANOPKI_ACME_IDENTITY_ID, ANOPKI_ACME_ISSUER_ID and ANOPKI_ACME_PROFILE_ID must be set together")
	}
	if configured && bootstrap {
		return acmeDefaultsConfig{}, fmt.Errorf("ANOPKI_ACME_BOOTSTRAP_DEFAULTS cannot be combined with ANOPKI_ACME_ISSUER_ID")
	}
	return acmeDefaultsConfig{
		BootstrapDefaults: bootstrap,
		IdentityID:        identityID,
		IssuerID:          issuerID,
		ProfileID:         profileID,
		ValidityPeriod:    validity,
		IssuerKeyRef:      envOrDefault("ANOPKI_ACME_BOOTSTRAP_ISSUER_KEY_REF", defaultACMESmokeIssuerKeyRef),
	}, nil
}

func loadACMENonceConfig() (acmeNonceConfig, error) {
	store := strings.TrimSpace(envOrDefault("ANOPKI_ACME_NONCE_STORE", "memory"))
	switch store {
	case "memory", "sql":
	default:
		return acmeNonceConfig{}, fmt.Errorf("ANOPKI_ACME_NONCE_STORE must be memory or sql")
	}
	if isProductionEnv(os.Getenv("ANOPKI_ENV")) && store != "sql" {
		return acmeNonceConfig{}, fmt.Errorf("ANOPKI_ACME_NONCE_STORE must be sql when ANOPKI_ENV=production")
	}
	return acmeNonceConfig{Store: store}, nil
}

func bootstrapACMEDefaults(ctx context.Context, svc *lifecycle.Service, validity time.Duration, issuerKeyRef string) (httpapi.ACMEConfig, error) {
	issuerCertificatePEM, issuerKeyRef, err := ensureACMESmokeIssuerMaterial(issuerKeyRef)
	if err != nil {
		return httpapi.ACMEConfig{}, err
	}
	identity, err := svc.CreateIdentity(ctx, "system", lifecycle.CreateIdentityRequest{
		Type:         "machine",
		Name:         "acme-smoke-edge-01",
		ExternalID:   "acme-smoke-edge-01",
		Owner:        "platform",
		MetadataJSON: `{"team":"platform","service":"acme-smoke","environment":"local","deployment_target":"local"}`,
	})
	if err != nil {
		return httpapi.ACMEConfig{}, err
	}
	issuer, err := svc.CreateIssuer(ctx, "system", lifecycle.CreateIssuerRequest{
		Name:           "acme-smoke-issuer",
		Kind:           "intermediate_ca",
		CertificatePEM: issuerCertificatePEM,
		KeyRef:         issuerKeyRef,
	})
	if err != nil {
		return httpapi.ACMEConfig{}, err
	}
	profile, err := svc.CreateCertificateProfile(ctx, "system", lifecycle.CreateCertificateProfileRequest{
		IssuerID:                   issuer.ID,
		Name:                       "acme-smoke-profile",
		ValidityPeriodSeconds:      int64(validity.Seconds()),
		AllowedDNSPatterns:         []string{"*.example.test"},
		AllowedIPRanges:            []string{"127.0.0.0/8"},
		AllowedSignatureAlgorithms: []string{"rsa_with_sha256"},
	})
	if err != nil {
		return httpapi.ACMEConfig{}, err
	}
	return httpapi.ACMEConfig{
		DefaultIdentityID:           identity.ID,
		DefaultIssuerID:             issuer.ID,
		DefaultCertificateProfileID: profile.ID,
		DefaultValidityPeriod:       validity,
	}, nil
}

func ensureACMESmokeIssuerMaterial(issuerKeyRef string) (string, string, error) {
	if strings.TrimSpace(issuerKeyRef) == "" {
		return "", "", fmt.Errorf("ANOPKI_ACME_BOOTSTRAP_ISSUER_KEY_REF must not be empty")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("generate ACME smoke issuer key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("generate ACME smoke issuer serial: %w", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "AnoPKI ACME Smoke CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", "", fmt.Errorf("create ACME smoke issuer certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("marshal ACME smoke issuer key: %w", err)
	}
	keyDir := filepath.Dir(issuerKeyRef)
	if keyDir != "." {
		if err := os.MkdirAll(keyDir, 0700); err != nil {
			return "", "", fmt.Errorf("create ACME smoke issuer key dir: %w", err)
		}
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(issuerKeyRef, keyPEM, 0600); err != nil {
		return "", "", fmt.Errorf("write ACME smoke issuer key: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return certPEM, issuerKeyRef, nil
}

func parseBoolEnv(name string, fallback bool) (bool, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	return parsed, nil
}

func parseDurationEnv(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}

func parseNonNegativeDurationEnv(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("%s must be non-negative", name)
	}
	return parsed, nil
}

func parsePositiveIntEnv(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}
