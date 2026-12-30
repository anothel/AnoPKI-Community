// SPDX-License-Identifier: MPL-2.0
package httpapi

import (
	"context"
	"errors"
	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"net/http"
	"time"
)

type auth59 struct{ id, hash string }

// NewWithKeyedRenewal is an explicit internal opt-in after ledger provisioning.
// Keep the original authentication, admission and ACME pipeline. No constructor
// used by the default deployment enables this behavior.
func NewWithKeyedRenewal(svc *lifecycle.Service, auth AuthConfig, acme ACMEConfig, gate RequestAuthorizer) (*Server, error) {
	if svc == nil || auth.Mode != AuthModeAPIKey {
		return nil, domain.ErrInvalidRequest
	}
	s := NewWithAuthorizer(svc, auth, acme, gate)
	s.keyed59 = true
	return s, nil
}

var errReconcile59 = errors.New("renewal result unavailable")

func (s *Server) handle59(w http.ResponseWriter, q *http.Request, in renewCertificateRequest) {
	who, ok := q.Context().Value(auth59{}).(auth59)
	if s.auth.Mode != AuthModeAPIKey || !ok || who.id == "" || len(q.Header.Values("Authorization")) != 1 {
		s.writeError(w, q, domain.ErrUnauthorized)
		return
	}
	keys := q.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		s.writeError(w, q, domain.ErrInvalidRequest)
		return
	}
	ctx, cancel := context.WithTimeout(q.Context(), 10*time.Second)
	defer cancel()
	row, a, e := s.service.CandidateHTTP59(ctx, requestActor(q), q.PathValue("id"), lifecycle.RenewCertificateRequest{CSRPEM: in.CSRPEM, RequestedNotAfter: in.RequestedNotAfter}, who.id, who.hash, keys[0], func(k domain.APIKey) bool { return apiKeyAllowsScope(k, requiredScopeWrite) })
	if e != nil {
		switch a {
		case r.InvalidKey:
			e = domain.ErrInvalidRequest
		case r.Conflict, r.Expired:
			e = domain.ErrInvalidTransition
		case r.Reconcile:
			if statusForError(e) >= 500 {
				e = errReconcile59
			}
		}
		s.writeError(w, q, e)
		return
	}
	switch a {
	case r.Create:
		writeJSON(w, http.StatusCreated, toEnrollmentResponse(row))
	case r.Replay:
		writeJSON(w, http.StatusOK, toEnrollmentResponse(row))
	case r.Reconcile:
		s.writeError(w, q, errReconcile59)
	default:
		s.writeError(w, q, domain.ErrInvalidTransition)
	}
}
