package session

import (
	"slices"
	"time"
)

// Shared is a browser's shared session: the person signed in in that browser and
// each way they proved who they are, so that a second app of the deployment can
// sign the same person in without showing a page. It names no tenant: the
// organisation is chosen per app session, at its token issue.
//
// The browser holds its id and a secret; the record keeps only the secret's
// hash, which is replaced at every sign-in, so a value the browser held before a
// sign-in signs nobody in after it. It still names the session, so that the
// browser's sign-out ends it and the same person's next sign-in joins it.
type Shared struct {
	SecretHash string `json:"secret_hash"`

	Subject         string `json:"subject"`
	Name            string `json:"name,omitempty"`
	GivenName       string `json:"given_name,omitempty"`
	FamilyName      string `json:"family_name,omitempty"`
	SerialNumber    string `json:"serial_number,omitempty"`
	DirectoryIssuer string `json:"directory_issuer,omitempty"`
	DirectoryGuest  bool   `json:"directory_guest,omitempty"`

	// Ways are the ways the person signed in in this browser, the most recent
	// last; a way signed in again replaces its earlier entry.
	Ways []Way `json:"ways"`
	// ExpiresAt is when the shared session ends: the end of the first way it
	// kept. A later sign-in moves it only in its last hour (renewWithin).
	ExpiresAt time.Time `json:"expires_at"`
}

// Way is one sign-in kept by a shared session: the method, the level it
// proved, when the person authenticated and by what means (what an ID token
// states), and its end: a whole session lifetime after its sign-in completed,
// or the shared session's end where that comes first. Nothing renews it.
type Way struct {
	Method   string    `json:"method"`
	LoA      string    `json:"loa,omitempty"`
	AuthTime int64     `json:"auth_time,omitempty"`
	AMR      []string  `json:"amr,omitempty"`
	SignedIn time.Time `json:"signed_in"`
	Ends     time.Time `json:"ends"`
}

// renewWithin is how close to its end a shared session must be for a fresh
// sign-in to move that end. Earlier than that, the end stays where the first
// sign-in put it, so that a person signs in once a day. Inside it, the fresh
// sign-in is the next day's: a person who has just signed in is not to be cut
// off minutes later.
const renewWithin = time.Hour

// Expired reports whether every way of the shared session has ended at now. A
// shared session with no end recorded is treated as ended.
func (s *Shared) Expired(now time.Time) bool {
	return s.ExpiresAt.IsZero() || !now.Before(s.ExpiresAt)
}

// Keep records w as the most recent way, in place of an earlier sign-in by the
// same method. The first way kept sets the shared session's end. A later one
// ends no later than it, unless less than renewWithin of it was left when that
// sign-in completed: then the shared session gets the later way's end. The ways
// kept before keep their own.
func (s *Shared) Keep(w Way) {
	s.Ways = slices.DeleteFunc(s.Ways, func(o Way) bool { return o.Method == w.Method })
	if s.ExpiresAt.IsZero() || (s.ExpiresAt.Sub(w.SignedIn) < renewWithin && w.Ends.After(s.ExpiresAt)) {
		s.ExpiresAt = w.Ends
	} else if w.Ends.After(s.ExpiresAt) {
		w.Ends = s.ExpiresAt
	}
	s.Ways = append(s.Ways, w)
}
