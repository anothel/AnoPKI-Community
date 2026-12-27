// SPDX-License-Identifier: MPL-2.0
package lifecycle

import (
	"context"
	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/store"
)

func (s *Service) CandidateHTTP59(ctx context.Context, actor, id string, req RenewCertificateRequest, credential, tokenHash, key string, scope func(domain.APIKey) bool) (domain.Enrollment, r.Action, error) {
	check := func(c context.Context, repo store.Repository, credential, actor, target string) error {
		current, e := repo.GetAPIKey(c, credential)
		if e != nil {
			return e
		}
		if scope == nil || !scope(current) || current.ID != credential || current.TokenHash != tokenHash || tokenHash == "" || current.Actor != actor || current.Status != domain.APIKeyActive || (!current.ExpiresAt.IsZero() && !current.ExpiresAt.After(s.clock.Now())) || target != id {
			return domain.ErrForbidden
		}
		return nil
	}
	return s.renew59(ctx, actor, id, req, renewal59{credential: credential, key: key, allow: check})
}
