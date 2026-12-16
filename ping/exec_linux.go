//go:build linux

package ping

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

type execSession struct {
	path, address string
}

func openExec(ip net.IP) (session, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, errors.New("IPv4 address required")
	}
	path, err := exec.LookPath("ping")
	if err != nil {
		return nil, err
	}
	// The argument is the canonical dotted form of a parsed address, never caller text.
	return &execSession{path: path, address: v4.String()}, nil
}

func (e *execSession) close() {}

var replyTime = regexp.MustCompile(`time[=<]([0-9]+(?:\.[0-9]+)?) ?ms`)

// parseReplyTime reads the round trip from iputils ping output.
func parseReplyTime(output []byte) (time.Duration, bool) {
	m := replyTime.FindSubmatch(output)
	if m == nil {
		return 0, false
	}
	ms, err := strconv.ParseFloat(string(m[1]), 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(ms * float64(time.Millisecond)), true
}

func (e *execSession) probe(ctx context.Context, _ int, timeout time.Duration) (time.Duration, bool) {
	wait := int((timeout + time.Second - 1) / time.Second)
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, e.path, "-n", "-c", "1", "-W", strconv.Itoa(wait), e.address)
	command.Env = []string{"LC_ALL=C"}
	output, err := command.Output()
	if err != nil {
		return 0, false
	}
	return parseReplyTime(output)
}
