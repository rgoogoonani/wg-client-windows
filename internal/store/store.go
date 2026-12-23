// Package store persists profiles (VPN configurations) and settings.
//
// Metadata lives in profiles.json; the sensitive part of every profile (the
// config text and any credentials) lives in its own file encrypted with the
// platform Protector (DPAPI on Windows).
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
)

// ErrNotFound is returned for unknown profile IDs.
var ErrNotFound = errors.New("profile not found")

// Quota is an optional data limit for a profile.
type Quota struct {
	LimitBytes uint64 `json:"limitBytes"`
	// Period is "month" (resets on ResetDay every month) or "total".
	Period   string `json:"period"`
	ResetDay int    `json:"resetDay,omitempty"` // 1..28
}

// Profile is the non-secret metadata of a VPN configuration.
type Profile struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Protocol   config.Protocol `json:"protocol"`
	Server     string          `json:"server"`
	CreatedAt  time.Time       `json:"createdAt"`
	LastUsedAt time.Time       `json:"lastUsedAt,omitempty"`
	Favorite   bool            `json:"favorite,omitempty"`
	Order      int             `json:"order"`
	Quota      *Quota          `json:"quota,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
	// NeedsCredentials is set for OpenVPN profiles that require a username
	// and password, or the password of their private key, which have not
	// been provided yet.
	NeedsCredentials bool `json:"needsCredentials,omitempty"`
	// FullTunnel is true when the profile routes all traffic.
	FullTunnel bool `json:"fullTunnel"`
	// SubscriptionID links profiles that came from a subscription link.
	SubscriptionID string `json:"subscriptionId,omitempty"`
	// SubscriptionItem is the name the config has in the subscription.
	SubscriptionItem string `json:"subscriptionItem,omitempty"`
	// Group is an optional folder name used to organise profiles.
	Group string `json:"group,omitempty"`
}

// Secret is the sensitive part of a profile.
type Secret struct {
	Text     string `json:"text"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// KeyPassword unlocks an encrypted OpenVPN private key.
	KeyPassword string `json:"keyPassword,omitempty"`
}

// Protector encrypts data at rest.
type Protector interface {
	Protect([]byte) ([]byte, error)
	Unprotect([]byte) ([]byte, error)
}

// NopProtector stores data as-is (used on non-Windows platforms and tests;
// files are still created with 0600 permissions).
type NopProtector struct{}

func (NopProtector) Protect(b []byte) ([]byte, error)   { return b, nil }
func (NopProtector) Unprotect(b []byte) ([]byte, error) { return b, nil }

// Store manages profiles on disk. It is safe for concurrent use.
type Store struct {
	dir       string
	protector Protector

	mu       sync.Mutex
	profiles []*Profile
}

// Open loads (or creates) a store in dir.
func Open(dir string, p Protector) (*Store, error) {
	if p == nil {
		p = NopProtector{}
	}
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, protector: p}
	b, err := os.ReadFile(s.indexPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.profiles); err != nil {
			// Keep the broken file for inspection and start fresh rather than
			// refusing to run.
			_ = os.Rename(s.indexPath(), s.indexPath()+".corrupt")
			s.profiles = nil
		}
	}
	// Drop entries whose secret file vanished.
	kept := s.profiles[:0]
	for _, pr := range s.profiles {
		if pr != nil && pr.ID != "" {
			if _, err := os.Stat(s.secretPath(pr.ID)); err == nil {
				kept = append(kept, pr)
			}
		}
	}
	s.profiles = kept
	return s, nil
}

func (s *Store) indexPath() string { return filepath.Join(s.dir, "profiles.json") }
func (s *Store) secretPath(id string) string {
	return filepath.Join(s.dir, "profiles", id+".cfg")
}

// WriteFileAtomic writes data to path via a temporary file and rename so a
// crash never leaves a half written file behind.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(perm); err != nil && !isWindows {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *Store) saveIndexLocked() error {
	b, err := json.MarshalIndent(s.profiles, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.indexPath(), b, 0o600)
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func clone(p *Profile) Profile {
	c := *p
	if p.Quota != nil {
		q := *p.Quota
		c.Quota = &q
	}
	c.Warnings = append([]string(nil), p.Warnings...)
	return c
}

// List returns all profiles ordered for display (favorites first, then by
// the user's order).
func (s *Store) List() []Profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Profile, 0, len(s.profiles))
	for _, p := range s.profiles {
		out = append(out, clone(p))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Favorite != out[j].Favorite {
			return out[i].Favorite
		}
		return out[i].Order < out[j].Order
	})
	return out
}

// Get returns one profile.
func (s *Store) Get(id string) (Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.profiles {
		if p.ID == id {
			return clone(p), nil
		}
	}
	return Profile{}, ErrNotFound
}

func (s *Store) uniqueNameLocked(name, exceptID string) string {
	taken := map[string]bool{}
	for _, p := range s.profiles {
		if p.ID != exceptID {
			taken[strings.ToLower(p.Name)] = true
		}
	}
	if !taken[strings.ToLower(name)] {
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s (%d)", name, i)
		if !taken[strings.ToLower(n)] {
			return n
		}
	}
}

func metaFromParsed(p *Profile, parsed *config.Parsed) {
	p.Protocol = parsed.Protocol
	p.Server = parsed.Server()
	p.Warnings = append([]string(nil), parsed.Warnings...)
	switch {
	case parsed.WG != nil:
		v4, v6 := parsed.WG.HasDefaultRoute()
		p.FullTunnel = v4 || v6
	case parsed.OVPN != nil:
		// The server usually pushes redirect-gateway; assume a full tunnel.
		p.FullTunnel = true
	}
}

// loginMissing reports whether the user has to enter something before this
// config can connect.
func loginMissing(parsed *config.Parsed, sec Secret) bool {
	ov := parsed.OVPN
	if ov == nil {
		return false
	}
	return ov.NeedsCredentials && (sec.Username == "" || sec.Password == "") || ov.NeedsKeyPassword && sec.KeyPassword == ""
}

func secretFromParsed(parsed *config.Parsed) Secret {
	sec := Secret{Text: parsed.Text}
	if parsed.OVPN != nil {
		sec.Username, sec.Password = parsed.OVPN.Username, parsed.OVPN.Password
	}
	return sec
}

// Add stores a new profile and returns it. The name is made unique.
func (s *Store) Add(name string, parsed *config.Parsed) (Profile, error) {
	return s.AddWith(name, parsed, nil)
}

// AddWith is Add with a hook to set extra metadata before saving.
func (s *Store) AddWith(name string, parsed *config.Parsed, extra func(*Profile)) (Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maxOrder := 0
	for _, p := range s.profiles {
		if p.Order >= maxOrder {
			maxOrder = p.Order + 1
		}
	}
	p := &Profile{
		ID:        newID(),
		Name:      s.uniqueNameLocked(name, ""),
		CreatedAt: time.Now().UTC(),
		Order:     maxOrder,
	}
	metaFromParsed(p, parsed)
	sec := secretFromParsed(parsed)
	p.NeedsCredentials = loginMissing(parsed, sec)
	if extra != nil {
		extra(p)
	}
	if err := s.writeSecret(p.ID, sec); err != nil {
		return Profile{}, err
	}
	s.profiles = append(s.profiles, p)
	if err := s.saveIndexLocked(); err != nil {
		_ = os.Remove(s.secretPath(p.ID))
		s.profiles = s.profiles[:len(s.profiles)-1]
		return Profile{}, err
	}
	return clone(p), nil
}

// Texts returns the config texts of all profiles, to recognise duplicates.
func (s *Store) Texts() map[string]bool {
	out := map[string]bool{}
	for _, p := range s.List() {
		if sec, err := s.Secret(p.ID); err == nil {
			out[sec.Text] = true
		}
	}
	return out
}

func (s *Store) writeSecret(id string, sec Secret) error {
	b, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	enc, err := s.protector.Protect(b)
	if err != nil {
		return fmt.Errorf("encrypting profile: %w", err)
	}
	return WriteFileAtomic(s.secretPath(id), enc, 0o600)
}

// Secret returns the decrypted secret part of a profile.
func (s *Store) Secret(id string) (Secret, error) {
	var sec Secret
	b, err := os.ReadFile(s.secretPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return sec, ErrNotFound
	}
	if err != nil {
		return sec, err
	}
	dec, err := s.protector.Unprotect(b)
	if err != nil {
		return sec, fmt.Errorf("decrypting profile: %w", err)
	}
	err = json.Unmarshal(dec, &sec)
	return sec, err
}

// Update applies fn to a profile's metadata and saves it.
func (s *Store) Update(id string, fn func(*Profile) error) (Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.profiles {
		if p.ID == id {
			c := clone(p)
			if err := fn(&c); err != nil {
				return Profile{}, err
			}
			c.ID = p.ID
			c.Name = s.uniqueNameLocked(strings.TrimSpace(c.Name), id)
			if c.Name == "" {
				c.Name = p.Name
			}
			old := *p
			*p = c
			if err := s.saveIndexLocked(); err != nil {
				*p = old
				return Profile{}, err
			}
			return clone(p), nil
		}
	}
	return Profile{}, ErrNotFound
}

// UpdateConfig replaces the config of an existing profile (edit feature).
func (s *Store) UpdateConfig(id string, parsed *config.Parsed, keepCredentials bool) (Profile, error) {
	old, err := s.Secret(id)
	if err != nil {
		return Profile{}, err
	}
	sec := secretFromParsed(parsed)
	if keepCredentials {
		if sec.Username == "" {
			sec.Username, sec.Password = old.Username, old.Password
		}
		sec.KeyPassword = old.KeyPassword
	}
	if err := s.writeSecret(id, sec); err != nil {
		return Profile{}, err
	}
	return s.Update(id, func(p *Profile) error {
		metaFromParsed(p, parsed)
		p.NeedsCredentials = loginMissing(parsed, sec)
		return nil
	})
}

// SetCredentials stores OpenVPN login details for a profile.
func (s *Store) SetCredentials(id, username, password, keyPassword string) error {
	sec, err := s.Secret(id)
	if err != nil {
		return err
	}
	parsed, err := config.Parse(sec.Text, nil)
	if err != nil {
		return err
	}
	sec.Username, sec.Password, sec.KeyPassword = username, password, keyPassword
	if err := s.writeSecret(id, sec); err != nil {
		return err
	}
	_, err = s.Update(id, func(p *Profile) error {
		p.NeedsCredentials = loginMissing(parsed, sec)
		return nil
	})
	return err
}

// Delete removes a profile.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.profiles {
		if p.ID == id {
			s.profiles = append(s.profiles[:i], s.profiles[i+1:]...)
			if err := s.saveIndexLocked(); err != nil {
				return err
			}
			_ = os.Remove(s.secretPath(id))
			return nil
		}
	}
	return ErrNotFound
}

// Reorder sets the display order to the given ID sequence. Unknown IDs are
// ignored and missing ones keep their relative order at the end.
func (s *Store) Reorder(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := map[string]int{}
	for i, id := range ids {
		pos[id] = i
	}
	next := len(ids)
	sort.SliceStable(s.profiles, func(i, j int) bool { return s.profiles[i].Order < s.profiles[j].Order })
	for _, p := range s.profiles {
		if i, ok := pos[p.ID]; ok {
			p.Order = i
		} else {
			p.Order = next
			next++
		}
	}
	return s.saveIndexLocked()
}
