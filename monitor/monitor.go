// Package monitor assembles the built-in host, SNMP and hypervisor collectors.
package monitor

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/collectors"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/hypervisor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/ping"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/snmp"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

func Collectors(executor transport.Executor, credentials transport.Credentials) map[hostmonitor.Group]hostmonitor.Collector {
	all := collectors.Builtins(executor)
	network := snmp.New(credentials)
	for _, group := range []hostmonitor.Group{hostmonitor.System, hostmonitor.Storage, hostmonitor.Network} {
		native := all[group]
		all[group] = hostmonitor.CollectorFunc(func(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
			if req.Target.Transport == "snmp" {
				return network.Collect(ctx, req)
			}
			return native.Collect(ctx, req)
		})
	}
	all[hostmonitor.Ping] = ping.New()
	all[hostmonitor.Hypervisor] = hypervisor.Builtin(executor, credentials)
	all[hostmonitor.LDAPResponse] = ldapResponse(credtest.TransportCredentials{Provider: credentials})
	all[hostmonitor.DNSResponse] = hostmonitor.CollectorFunc(dnsResponse)
	return all
}

func responseRecord(id string, started time.Time) hm.Result {
	latency := hm.Metric{Value: float64(time.Since(started)) / float64(time.Millisecond), Unit: "ms", Type: "gauge"}
	record := hm.Record{ID: id, Metrics: map[string]hm.Metric{"response_time": latency}}
	return hm.Result{Records: []hm.Record{record}}
}

func ldapResponse(provider credtest.Credentials) hm.CollectorFunc {
	return func(ctx context.Context, req hm.Request) (hm.Result, error) {
		o := req.Target.Options.LDAP
		if o == nil || o.Host == "" || len(o.CredentialRefs) == 0 {
			return hm.Result{}, &hm.CollectionError{Code: "invalid_configuration", Message: "Set the LDAP host, and name at least one login under credentials.ldap."}
		}
		// Try each name under credentials.ldap in order, moving on only when the directory rejects the
		// login or the name has no secret here.
		var failure *hm.CollectionError
		for _, ref := range o.CredentialRefs {
			credential, err := provider.Resolve(ctx, ref)
			if err != nil {
				if ctx.Err() != nil {
					return hm.Result{}, ctx.Err()
				}
				failure = &hm.CollectionError{Code: "credentials_unavailable", Message: "The LDAP credential reference could not be resolved."}
				continue
			}
			started := time.Now()
			outcome := credtest.LDAPRead(ctx, o.Host, o.Port, o.BaseDN, o.StartTLS, credential, min(int64(req.MaxOutputBytes), 16<<20))
			if outcome.Authorization == credtest.Passed {
				return responseRecord("ldap", started), nil
			}
			failure = &hm.CollectionError{Code: outcome.Code, Message: outcome.Message}
			if outcome.Authentication != credtest.Failed || ctx.Err() != nil {
				break // only a rejected login is the credential's fault; another name will not help otherwise
			}
		}
		return hm.Result{}, failure
	}
}

func dnsResponse(ctx context.Context, req hm.Request) (hm.Result, error) {
	o := req.Target.Options.DNS
	if o == nil || net.ParseIP(o.Server) == nil || strings.TrimSpace(o.Name) == "" {
		return hm.Result{}, &hm.CollectionError{Code: "invalid_configuration", Message: "Set a DNS server IP and the name to query."}
	}
	kind := strings.ToUpper(o.Type)
	if kind == "" {
		kind = "A"
	}
	qtype := dns.StringToType[kind]
	if _, ok := dns.IsDomainName(o.Name); !ok || (qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypeSRV) {
		return hm.Result{}, &hm.CollectionError{Code: "invalid_configuration", Message: "Use a valid DNS name and record type A, AAAA or SRV."}
	}
	port := o.Port
	if port == 0 {
		port = 53
	}
	if port < 1 || port > 65535 {
		return hm.Result{}, &hm.CollectionError{Code: "invalid_configuration", Message: "DNS port must be between 1 and 65535."}
	}
	address := net.JoinHostPort(o.Server, strconv.Itoa(port))
	query := new(dns.Msg).SetQuestion(dns.Fqdn(o.Name), qtype)
	started := time.Now()
	client := dns.Client{Net: "udp"}
	reply, _, err := client.ExchangeContext(ctx, query, address)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, _, err = client.ExchangeContext(ctx, query, address)
	}
	if err != nil {
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			return hm.Result{}, &hm.CollectionError{Code: "timeout", Message: "The configured DNS server did not answer before the timeout.", Cause: err}
		}
		return hm.Result{}, &hm.CollectionError{Code: "dns_failed", Message: "The configured DNS server did not return a valid response.", Cause: err}
	}
	if err := checkDNSAnswer(query, reply); err != nil {
		return hm.Result{}, err
	}
	return responseRecord("dns", started), nil
}

func checkDNSAnswer(query, reply *dns.Msg) error {
	q := query.Question[0]
	if reply.Truncated || !reply.Response || reply.Id != query.Id || len(reply.Question) != 1 || !strings.EqualFold(reply.Question[0].Name, q.Name) || reply.Question[0].Qtype != q.Qtype || reply.Question[0].Qclass != q.Qclass {
		return &hm.CollectionError{Code: "dns_failed", Message: "DNS response does not match the requested lookup."}
	}
	if reply.Rcode != dns.RcodeSuccess {
		return &hm.CollectionError{Code: "dns_failed", Message: "DNS lookup returned " + dns.RcodeToString[reply.Rcode] + "."}
	}
	for _, rr := range reply.Answer {
		h := rr.Header()
		if h.Rrtype == q.Qtype && h.Class == q.Qclass && strings.EqualFold(h.Name, q.Name) {
			return nil
		}
	}
	return &hm.CollectionError{Code: "dns_no_answer", Message: "No direct record of the requested type was returned for this name."}
}
