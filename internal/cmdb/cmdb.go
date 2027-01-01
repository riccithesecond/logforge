// Package cmdb loads the environment CMDB and resolves users and devices to
// canonical field values.
//
// Entity consistency is what makes synthetic logs useful for join-based
// detections: the same user must carry the same DeviceId, IP, UPN and cloud
// principal in every table. Every resolution goes through Resolver so the agent
// never has a reason to invent an identifier.
package cmdb

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// CloudIdentity binds a CMDB user to a principal in a cloud or SaaS provider so
// AWSCloudTrail, GCPAuditLogs, AzureActivity and GitHub rows use the same actor.
type CloudIdentity struct {
	Provider  string `json:"provider"`  // aws | gcp | azure | github | okta ...
	Account   string `json:"account"`   // AWS account id, GCP project, Azure subscription, GitHub org
	Principal string `json:"principal"` // ARN, email, object id, login
	Role      string `json:"role,omitempty"`
	AccessKey string `json:"access_key_id,omitempty"` // synthetic AKIA… id for CloudTrail
}

type User struct {
	Username         string          `json:"username"`
	Email            string          `json:"email"`
	UPN              string          `json:"upn"`
	DisplayName      string          `json:"display_name"`
	Department       string          `json:"department"`
	Title            string          `json:"title"`
	ObjectID         string          `json:"object_id"` // Entra object id, used by SigninLogs / IdentityLogonEvents
	IsVIP            bool            `json:"is_vip"`
	Manager          string          `json:"manager,omitempty"`
	Workstation      string          `json:"workstation,omitempty"`
	NormalLoginHours string          `json:"normal_login_hours"`
	NormalLoginDays  []string        `json:"normal_login_days"`
	NormalSourceIPs  []string        `json:"normal_source_ips"`
	Location         string          `json:"location,omitempty"` // "City, CC" for sign-in geo fields
	UserAgent        string          `json:"user_agent,omitempty"`
	MFAEnrolled      bool            `json:"mfa_enrolled"`
	CloudIdentities  []CloudIdentity `json:"cloud_identities,omitempty"`
}

type Device struct {
	Hostname      string `json:"hostname"`
	DeviceID      string `json:"device_id"`
	FQDN          string `json:"fqdn"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	OSBuild       string `json:"os_build,omitempty"`
	PrimaryUser   string `json:"primary_user,omitempty"`
	Department    string `json:"department,omitempty"`
	IPAddress     string `json:"ip_address"`
	MACAddress    string `json:"mac_address,omitempty"`
	Subnet        string `json:"subnet"`
	Managed       bool   `json:"managed"`
	AVProduct     string `json:"av_product,omitempty"`
	SensorVersion string `json:"sensor_version,omitempty"`
	AssetType     string `json:"asset_type"` // workstation | server
	Role          string `json:"role,omitempty"`
	Criticality   string `json:"criticality,omitempty"`
}

type Network struct {
	Domain            string   `json:"domain"`
	NetbiosDomain     string   `json:"netbios_domain"`
	InternalSubnets   []string `json:"internal_subnets"`
	DMZSubnets        []string `json:"dmz_subnets,omitempty"`
	DomainControllers []string `json:"domain_controllers"`
	DNSServers        []string `json:"dns_servers"`
	ProxyAddress      string   `json:"proxy_address,omitempty"`
	EmailGateway      string   `json:"email_gateway,omitempty"`
	VPNGateway        string   `json:"vpn_gateway,omitempty"`
	PublicEgressIPs   []string `json:"public_egress_ips,omitempty"`
}

// CloudAccount describes a tenant-level cloud boundary (AWS account, GCP
// project, Azure subscription, GitHub org).
type CloudAccount struct {
	Provider string   `json:"provider"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	TenantID string   `json:"tenant_id,omitempty"` // Azure tenant / GCP org
	Regions  []string `json:"regions,omitempty"`
}

type Infrastructure struct {
	EmailSecurity    []string       `json:"email_security"`
	EndpointSecurity string         `json:"endpoint_security"`
	Proxy            string         `json:"proxy,omitempty"`
	IdentityProvider string         `json:"identity_provider"`
	SIEM             string         `json:"siem"`
	CloudAccounts    []CloudAccount `json:"cloud_accounts,omitempty"`
}

type CMDB struct {
	Organization   string         `json:"organization"`
	Users          []User         `json:"users"`
	Devices        []Device       `json:"devices"`
	Servers        []Device       `json:"servers"`
	Network        Network        `json:"network"`
	Infrastructure Infrastructure `json:"infrastructure"`
}

// Summary is the PII-free view used in prompts and logs: counts only.
type Summary struct {
	Organization string `json:"organization"`
	Users        int    `json:"users"`
	Workstations int    `json:"workstations"`
	Servers      int    `json:"servers"`
	Domain       string `json:"domain"`
	Netbios      string `json:"netbios_domain"`
	CloudCount   int    `json:"cloud_accounts"`
}

func (c *CMDB) Summary() Summary {
	return Summary{
		Organization: c.Organization, Users: len(c.Users), Workstations: len(c.Devices),
		Servers: len(c.Servers), Domain: c.Network.Domain, Netbios: c.Network.NetbiosDomain,
		CloudCount: len(c.Infrastructure.CloudAccounts),
	}
}

// Load reads and validates a CMDB file. Errors name the offending entity but
// never echo field values such as emails or IPs beyond what is needed to fix
// the file.
func Load(path string) (*CMDB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates CMDB JSON. Unknown fields are rejected so a typo
// such as "workstaton" fails loudly instead of silently unbinding a device.
func Parse(b []byte) (*CMDB, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var c CMDB
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("CMDB JSON invalid: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *CMDB) validate() error {
	var errs []error
	if strings.TrimSpace(c.Organization) == "" {
		errs = append(errs, errors.New("organization is required"))
	}
	if c.Network.Domain == "" || c.Network.NetbiosDomain == "" {
		errs = append(errs, errors.New("network.domain and network.netbios_domain are required"))
	}
	for _, s := range append(append([]string{}, c.Network.InternalSubnets...), c.Network.DMZSubnets...) {
		if _, err := netip.ParsePrefix(s); err != nil {
			errs = append(errs, fmt.Errorf("network subnet %q is not CIDR", s))
		}
	}
	hosts := map[string]bool{}
	users := map[string]bool{}
	for i, d := range append(append([]Device{}, c.Devices...), c.Servers...) {
		if d.Hostname == "" || d.DeviceID == "" {
			errs = append(errs, fmt.Errorf("device #%d needs hostname and device_id", i))
			continue
		}
		if hosts[strings.ToLower(d.Hostname)] {
			errs = append(errs, fmt.Errorf("duplicate hostname %s", d.Hostname))
		}
		hosts[strings.ToLower(d.Hostname)] = true
		if _, err := netip.ParseAddr(d.IPAddress); err != nil {
			errs = append(errs, fmt.Errorf("device %s has an invalid ip_address", d.Hostname))
		}
		if d.Subnet != "" {
			if _, err := netip.ParsePrefix(d.Subnet); err != nil {
				errs = append(errs, fmt.Errorf("device %s has an invalid subnet", d.Hostname))
			}
		}
	}
	for _, u := range c.Users {
		if u.Username == "" {
			errs = append(errs, errors.New("a user is missing username"))
			continue
		}
		if users[strings.ToLower(u.Username)] {
			errs = append(errs, fmt.Errorf("duplicate username %s", u.Username))
		}
		users[strings.ToLower(u.Username)] = true
		if !strings.Contains(u.Email, "@") || !strings.Contains(u.UPN, "@") {
			errs = append(errs, fmt.Errorf("user %s needs an email and UPN containing @", u.Username))
		}
		if u.Workstation != "" && !hosts[strings.ToLower(u.Workstation)] {
			errs = append(errs, fmt.Errorf("user %s references workstation %s which is not in devices/servers", u.Username, u.Workstation))
		}
		for _, ip := range u.NormalSourceIPs {
			if _, err := netip.ParseAddr(ip); err != nil {
				errs = append(errs, fmt.Errorf("user %s has an invalid normal_source_ips entry", u.Username))
			}
		}
	}
	return errors.Join(errs...)
}
