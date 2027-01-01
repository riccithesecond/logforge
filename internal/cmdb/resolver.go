package cmdb

import (
	"net/netip"
	"strings"
)

// Resolver indexes the CMDB once so lookups during generation are O(1) and,
// more importantly, always return the same answer for the same entity.
type Resolver struct {
	c       *CMDB
	users   map[string]*User   // username, email, UPN, object id, cloud principal (lower-cased)
	devices map[string]*Device // hostname, FQDN, IP, device id (lower-cased)
}

func NewResolver(c *CMDB) *Resolver {
	r := &Resolver{c: c, users: map[string]*User{}, devices: map[string]*Device{}}
	for i := range c.Users {
		u := &c.Users[i]
		for _, k := range []string{u.Username, u.Email, u.UPN, u.ObjectID} {
			r.addUser(k, u)
		}
		for _, ci := range u.CloudIdentities {
			r.addUser(ci.Principal, u)
		}
	}
	add := func(list []Device) {
		for i := range list {
			d := &list[i]
			for _, k := range []string{d.Hostname, d.FQDN, d.IPAddress, d.DeviceID} {
				if k != "" {
					if _, exists := r.devices[strings.ToLower(k)]; !exists {
						r.devices[strings.ToLower(k)] = d
					}
				}
			}
		}
	}
	add(c.Devices)
	add(c.Servers)
	return r
}

func (r *Resolver) addUser(k string, u *User) {
	if k == "" {
		return
	}
	// First writer wins: a principal shared by two users would be a CMDB bug,
	// and silently re-pointing it would break cross-table consistency.
	if _, exists := r.users[strings.ToLower(k)]; !exists {
		r.users[strings.ToLower(k)] = u
	}
}

// CMDB exposes the underlying document (read-only by convention).
func (r *Resolver) CMDB() *CMDB { return r.c }

// UserContext is the canonical field bundle for a user. Field names are the
// MDE/Sentinel column they should populate so the model maps them directly.
type UserContext struct {
	Username         string          `json:"username"`
	DisplayName      string          `json:"display_name"`
	Department       string          `json:"department"`
	Title            string          `json:"title"`
	AccountName      string          `json:"AccountName"`
	AccountDomain    string          `json:"AccountDomain"`
	AccountUpn       string          `json:"AccountUpn"`
	AccountObjectID  string          `json:"AccountObjectId,omitempty"`
	Email            string          `json:"email"`
	DeviceName       string          `json:"DeviceName,omitempty"`
	DeviceID         string          `json:"DeviceId,omitempty"`
	DeviceFQDN       string          `json:"device_fqdn,omitempty"`
	DeviceOS         string          `json:"device_os,omitempty"`
	IPAddress        string          `json:"normal_ip,omitempty"`
	AllSourceIPs     []string        `json:"normal_source_ips,omitempty"`
	Location         string          `json:"location,omitempty"`
	UserAgent        string          `json:"user_agent,omitempty"`
	NormalLoginHours string          `json:"normal_login_hours"`
	NormalLoginDays  []string        `json:"normal_login_days"`
	IsVIP            bool            `json:"is_vip"`
	MFAEnrolled      bool            `json:"mfa_enrolled"`
	Manager          string          `json:"manager,omitempty"`
	CloudIdentities  []CloudIdentity `json:"cloud_identities,omitempty"`
}

// ResolveUser looks a user up by username, email, UPN, Entra object id or any
// cloud principal (case-insensitive, since identity providers are).
func (r *Resolver) ResolveUser(id string) (*UserContext, bool) {
	u, ok := r.users[strings.ToLower(strings.TrimSpace(id))]
	if !ok {
		return nil, false
	}
	ctx := &UserContext{
		Username: u.Username, DisplayName: u.DisplayName, Department: u.Department, Title: u.Title,
		AccountName: u.Username, AccountDomain: r.c.Network.NetbiosDomain, AccountUpn: u.UPN,
		AccountObjectID: u.ObjectID, Email: u.Email, AllSourceIPs: u.NormalSourceIPs,
		Location: u.Location, UserAgent: u.UserAgent,
		NormalLoginHours: u.NormalLoginHours, NormalLoginDays: u.NormalLoginDays,
		IsVIP: u.IsVIP, MFAEnrolled: u.MFAEnrolled, Manager: u.Manager, CloudIdentities: u.CloudIdentities,
	}
	if len(u.NormalSourceIPs) > 0 {
		ctx.IPAddress = u.NormalSourceIPs[0]
	}
	if u.Workstation != "" {
		if d, ok := r.devices[strings.ToLower(u.Workstation)]; ok {
			ctx.DeviceName, ctx.DeviceID, ctx.DeviceFQDN, ctx.DeviceOS = d.Hostname, d.DeviceID, d.FQDN, d.OS
			if ctx.IPAddress == "" {
				ctx.IPAddress = d.IPAddress
			}
		}
	}
	return ctx, true
}

// ResolveDevice looks a device or server up by hostname, FQDN, IP or device id.
func (r *Resolver) ResolveDevice(id string) (*Device, bool) {
	d, ok := r.devices[strings.ToLower(strings.TrimSpace(id))]
	return d, ok
}

// IsInternalIP reports whether ip falls inside a declared internal subnet; the
// agent uses it to decide whether a RemoteIP should be a CMDB host.
func (r *Resolver) IsInternalIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, s := range r.c.Network.InternalSubnets {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// UserBrief is the directory-style listing returned by FindUsers: enough to
// pick "the CFO" or "a developer with AWS access", not the full context.
type UserBrief struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Title       string   `json:"title"`
	Department  string   `json:"department"`
	IsVIP       bool     `json:"is_vip"`
	Clouds      []string `json:"cloud_providers,omitempty"`
}

// FindUsers matches query (case-insensitive substring) against username,
// display name, title, department and cloud provider. An empty query lists
// everyone, which is how the agent discovers who exists without the prompt
// carrying the directory.
func (r *Resolver) FindUsers(query string) []UserBrief {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []UserBrief
	for _, u := range r.c.Users {
		b := UserBrief{Username: u.Username, DisplayName: u.DisplayName, Title: u.Title, Department: u.Department, IsVIP: u.IsVIP}
		seen := map[string]bool{}
		for _, ci := range u.CloudIdentities {
			if !seen[ci.Provider] {
				b.Clouds = append(b.Clouds, ci.Provider)
				seen[ci.Provider] = true
			}
		}
		hay := strings.ToLower(strings.Join(append([]string{u.Username, u.DisplayName, u.Title, u.Department}, b.Clouds...), " "))
		if q == "" || strings.Contains(hay, q) || (q == "vip" && u.IsVIP) {
			out = append(out, b)
		}
	}
	return out
}
