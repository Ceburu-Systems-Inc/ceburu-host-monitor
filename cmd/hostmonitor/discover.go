package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/sweep"
)

// printDiscovery lists everything known, one device per line.
func printDiscovery(w io.Writer, engine *sweep.Engine) {
	fmt.Fprintf(w, "%-16s %-5s %-8s %-8s %-6s %-10s %s\n", "ADDRESS", "STATE", "OS", "VIA", "LOGIN", "CREDENTIAL", "EVIDENCE")
	for _, e := range engine.Store.All() {
		state, login := "up", "no"
		if !e.Up {
			state = "down"
			if e.LastSeen.IsZero() {
				state = "never" // named by the import file, has not answered yet
			}
		}
		if e.Authenticated {
			login = "yes"
		} else if e.IdentifyCode != "" {
			login = e.IdentifyCode
		}
		os, via := e.Guess.OS, e.Guess.Transport
		if os == "" {
			os = "?"
		}
		if via == "" {
			via = "-"
		}
		evidence := e.Guess.Reason
		if e.Comment != "" {
			evidence += " | file disagrees: " + e.Comment
		}
		fmt.Fprintf(w, "%-16s %-5s %-8s %-8s %-6s %-10s %s\n", e.IP, state, os, via, login, e.Credential, evidence)
	}
}

func summaryLine(s sweep.Summary) string {
	return strings.TrimSpace(fmt.Sprintf("probed %d, alive %d, new %d, went down %d, came up %d, logged in %d, no login %d", s.Probed, s.Alive, s.New, s.WentDown, s.CameUp, s.Authenticated, s.Unidentified))
}
