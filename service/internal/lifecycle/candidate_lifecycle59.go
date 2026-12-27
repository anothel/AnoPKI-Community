// SPDX-License-Identifier: MPL-2.0
package lifecycle

import (
	"context"
	"errors"
	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/store"
	"time"
)

type renewal59 struct {
	credential string
	key        string
	allow      func(context.Context, store.Repository, string, string, string) error
	outcome    r.Action
}

var errRetry59 = errors.New("renewal key rejected")

// Private service seam. Do not accept actor or credential IDs from headers.
func (s *Service) renew59(ctx context.Context, actor, certID string, req RenewCertificateRequest, k renewal59) (domain.Enrollment, r.Action, error) {
	k.outcome = r.Reconcile
	if k.allow == nil || isBlank(k.credential) || isBlank(actor) {
		return domain.Enrollment{}, r.Deny, errRetry59
	}
	if e := k.allow(ctx, s.repo, k.credential, actor, certID); e != nil {
		return domain.Enrollment{}, r.Deny, e
	}
	row, e := s.replacement59(ctx, actor, certID, req.CSRPEM, req.RequestedNotAfter, "certificate.renewal_requested", &k)
	if e != nil && (k.outcome == r.Create || k.outcome == r.Replay) {
		k.outcome = r.Reconcile
	}
	return row, k.outcome, e
}

func (k *renewal59) bind(ctx context.Context, repo store.Repository, actor string, row *domain.Enrollment, clock func() time.Time, revalidate, write func() error) error {
	req := r.Request{CredentialID: k.credential, CertificateID: row.SourceCertificateID, CSRPEM: row.CSRPEM, RequestedNotAfter: row.RequestedNotAfter, Keys: []string{k.key}, Authorized: true, PolicyValid: true}
	var validationErr error
	check := func(c context.Context) error {
		if e := k.allow(c, repo, k.credential, actor, req.CertificateID); e != nil {
			return e
		}
		validationErr = revalidate()
		return validationErr
	}
	create := func(c context.Context) (string, error) { return row.ID, write() }
	read := func(c context.Context, id string) error {
		found, e := repo.GetEnrollment(c, id)
		if e != nil {
			return e
		}
		// Status can change after approval, but the requested identity and
		// inspected CSR names must still match the validated request.
		if found.ID != id || found.SourceCertificateID != req.CertificateID ||
			found.IdentityID != row.IdentityID || found.IssuerID != row.IssuerID ||
			found.CertificateProfileID != row.CertificateProfileID || found.CSRPEM != row.CSRPEM ||
			!found.RequestedNotAfter.Equal(req.RequestedNotAfter) ||
			found.RequestedSubject != row.RequestedSubject ||
			!sameStringSet(found.RequestedDNSNames, row.RequestedDNSNames) ||
			!sameStringSet(found.RequestedIPAddresses, row.RequestedIPAddresses) ||
			!sameStringSet(found.CSRDNSNames, row.CSRDNSNames) ||
			!sameStringSet(found.CSRIPAddresses, row.CSRIPAddresses) {
			return errRetry59
		}
		*row = found
		return nil
	}
	a, _, e := store.WithinRenewal59(ctx, repo, req, clock, check, create, read)
	k.outcome = a
	if validationErr != nil {
		k.outcome = r.Reconcile
	}
	if e != nil {
		return e
	}
	if a != r.Create && a != r.Replay {
		return errRetry59
	}
	return nil
}
