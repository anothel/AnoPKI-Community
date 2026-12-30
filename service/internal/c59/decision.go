// SPDX-License-Identifier: MPL-2.0
// Package renewal models the PKI-39 opt-in decision inside a caller-owned
// transaction. It is intentionally isolated from HTTP and persistence.
package renewal

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"time"
)

const operation = "certificate.renewal_requested"
const window = 24 * time.Hour

type Action uint8

const (
	Deny Action = iota
	Legacy
	InvalidKey
	Create
	Replay
	Conflict
	Expired
	Reconcile
)

type Request struct {
	CredentialID, CertificateID, CSRPEM string
	RequestedNotAfter                   time.Time
	Keys                                []string // nil if absent; present but empty is invalid
	Authorized, PolicyValid             bool     // freshly checked for this credential and target
}

type Scope [32]byte
type Fingerprint [32]byte
type Record struct {
	Payload      Fingerprint
	EnrollmentID string
	CreatedAt    time.Time
	Tombstone    bool
}

// Lookup must read in the transaction holding the scope lock. A nil record
// means confirmed absence ONLY when authoritative=true. An unknown commit
// or a failed/ambiguous lookup must return authoritative=false.
type Lookup func(Scope) (record *Record, authoritative bool)

type Decision struct {
	Action       Action
	Scope        Scope // returned only when creating
	Payload      Fingerprint
	EnrollmentID string // authorized current readback is still required
}

func framed(fields ...string) [32]byte {
	h := sha256.New()
	for _, field := range fields {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		h.Write(size[:])
		h.Write([]byte(field))
	}
	return [32]byte(h.Sum(nil))
}

func Decide(req Request, now time.Time, lookup Lookup) Decision {
	if req.Keys == nil {
		return Decision{Action: Legacy}
	}
	if !req.Authorized || !req.PolicyValid || strings.TrimSpace(req.CredentialID) == "" ||
		strings.TrimSpace(req.CertificateID) == "" || strings.TrimSpace(req.CSRPEM) == "" ||
		now.IsZero() || !req.RequestedNotAfter.After(now) {
		return Decision{Action: Deny}
	}
	if len(req.Keys) != 1 || len(req.Keys[0]) < 16 || len(req.Keys[0]) > 128 {
		return Decision{Action: InvalidKey}
	}
	key := req.Keys[0]
	for i := 0; i < len(key); i++ {
		if key[i] < 33 || key[i] > 126 || key[i] == ',' {
			return Decision{Action: InvalidKey}
		}
	}
	scope := Scope(framed("renew-scope/v1", req.CredentialID, operation, key))
	payload := Fingerprint(framed("renew-payload/v1", operation, req.CertificateID, req.CSRPEM, req.RequestedNotAfter.UTC().Format(time.RFC3339Nano)))
	if lookup == nil {
		return Decision{Action: Reconcile}
	}
	row, known := lookup(scope)
	if !known {
		return Decision{Action: Reconcile}
	}
	if row == nil {
		return Decision{Action: Create, Scope: scope, Payload: payload}
	}
	if row.Tombstone {
		return Decision{Action: Expired}
	}
	if row.CreatedAt.IsZero() || now.Before(row.CreatedAt) || strings.TrimSpace(row.EnrollmentID) == "" || row.Payload == (Fingerprint{}) {
		return Decision{Action: Reconcile}
	}
	if !now.Before(row.CreatedAt.Add(window)) {
		return Decision{Action: Expired}
	}
	if row.Payload != payload {
		return Decision{Action: Conflict}
	}
	return Decision{Action: Replay, EnrollmentID: row.EnrollmentID}
}
