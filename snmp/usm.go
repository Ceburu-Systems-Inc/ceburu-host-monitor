package snmp

import (
	"errors"
	"strings"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
	"github.com/gosnmp/gosnmp"
)

// SNMPv3 security is a property of the credential, not of the target: discovery logs in with a list of
// credentials and has no per-device options. A credential names its level (SNMP_SECURITY_LEVEL) and
// protocols (SNMP_AUTH_PROTOCOL, SNMP_PRIVACY_PROTOCOL); all default to the strongest: authPriv, SHA-256
// and AES-128. An unknown name is an error, never a silent downgrade.

type securityLevel int

const (
	noAuthNoPriv securityLevel = iota
	authNoPriv
	authPriv
)

// authProtocols maps a protocol name to gosnmp's constant and its digest size in bytes.
var authProtocols = map[string]struct {
	protocol gosnmp.SnmpV3AuthProtocol
	size     int
}{
	"MD5": {gosnmp.MD5, 16}, "SHA": {gosnmp.SHA, 20}, "SHA224": {gosnmp.SHA224, 28},
	"SHA256": {gosnmp.SHA256, 32}, "SHA384": {gosnmp.SHA384, 48}, "SHA512": {gosnmp.SHA512, 64},
}

// privProtocols maps a protocol name to gosnmp's constant and its key size in bytes. AES-192/256 have two
// key-extension schemes: Blumenthal (AES192, AES256) and Reeder (AES192R, AES256R, which Cisco IOS uses).
var privProtocols = map[string]struct {
	protocol gosnmp.SnmpV3PrivProtocol
	key      int
}{
	"DES": {gosnmp.DES, 8}, "AES": {gosnmp.AES, 16}, "AES128": {gosnmp.AES, 16},
	"AES192": {gosnmp.AES192, 24}, "AES256": {gosnmp.AES256, 32},
	"AES192R": {gosnmp.AES192C, 24}, "AES256R": {gosnmp.AES256C, 32},
}

// otherVariant is the same privacy protocol with the other key-extension scheme.
var otherVariant = map[gosnmp.SnmpV3PrivProtocol]gosnmp.SnmpV3PrivProtocol{
	gosnmp.AES192: gosnmp.AES192C, gosnmp.AES192C: gosnmp.AES192,
	gosnmp.AES256: gosnmp.AES256C, gosnmp.AES256C: gosnmp.AES256,
}

// minPassphrase is the shortest passphrase USM allows (RFC 3414).
const minPassphrase = 8

func name(raw, fallback string) string {
	n := strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(raw))
	if n == "" {
		return fallback
	}
	return n
}

func levelOf(c transport.Credential) (securityLevel, error) {
	switch name(c.SNMPSecurityLevel, "AUTHPRIV") {
	case "AUTHPRIV":
		return authPriv, nil
	case "AUTHNOPRIV":
		return authNoPriv, nil
	case "NOAUTHNOPRIV":
		return noAuthNoPriv, nil
	}
	return 0, errors.New("unsupported SNMPv3 security level")
}

// usmFor builds the v3 message flags and user for a credential. flip selects the other AES-192/256
// key-extension scheme.
func usmFor(c transport.Credential, flip bool) (gosnmp.SnmpV3MsgFlags, *gosnmp.UsmSecurityParameters, error) {
	level, err := levelOf(c)
	if err != nil {
		return 0, nil, err
	}
	if c.Username == "" {
		return 0, nil, transport.ErrCredentialMismatch // a community, or another kind of login
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: c.Username, AuthenticationProtocol: gosnmp.NoAuth, PrivacyProtocol: gosnmp.NoPriv}
	if level == noAuthNoPriv {
		return gosnmp.NoAuthNoPriv, usm, nil
	}
	auth, ok := authProtocols[name(c.SNMPAuthProtocol, "SHA256")]
	if !ok {
		return 0, nil, errors.New("unsupported SNMP authentication protocol")
	}
	if len(c.SNMPAuthPassword) < minPassphrase {
		return 0, nil, errors.New("SNMPv3 authentication passphrase of at least 8 characters required")
	}
	usm.AuthenticationProtocol, usm.AuthenticationPassphrase = auth.protocol, c.SNMPAuthPassword
	if level == authNoPriv {
		return gosnmp.AuthNoPriv, usm, nil
	}
	priv, ok := privProtocols[name(c.SNMPPrivacyProtocol, "AES")]
	if !ok {
		return 0, nil, errors.New("unsupported SNMP privacy protocol")
	}
	if len(c.SNMPPrivacyPassword) < minPassphrase {
		return 0, nil, errors.New("SNMPv3 privacy passphrase of at least 8 characters required")
	}
	usm.PrivacyProtocol, usm.PrivacyPassphrase = priv.protocol, c.SNMPPrivacyPassword
	if flip {
		usm.PrivacyProtocol = otherVariant[priv.protocol]
	}
	return gosnmp.AuthPriv, usm, nil
}

// keyExtensionsDiffer reports whether the two AES-192/256 schemes derive different keys for this
// credential, which happens only when the authentication digest is shorter than the AES key. A device does
// not say which scheme it speaks, and the wrong one looks like a wrong passphrase, so both are tried.
func keyExtensionsDiffer(c transport.Credential) bool {
	if level, err := levelOf(c); err != nil || level != authPriv {
		return false
	}
	priv, ok := privProtocols[name(c.SNMPPrivacyProtocol, "AES")]
	if !ok || otherVariant[priv.protocol] == 0 {
		return false
	}
	auth, ok := authProtocols[name(c.SNMPAuthProtocol, "SHA256")]
	return ok && auth.size < priv.key
}
