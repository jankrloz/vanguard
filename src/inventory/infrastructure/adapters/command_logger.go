package adapters

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

var semverExtractRe = regexp.MustCompile(`v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`)

func isManagerIgnored(mgr string, ignored []string) bool {
	for _, ign := range ignored {
		if strings.EqualFold(ign, mgr) {
			return true
		}
	}
	return false
}

func emitScanLog(onEvent shareddomain.EventCallback, msg string) {
	if onEvent == nil || msg == "" {
		return
	}
	onEvent(shareddomain.UpgradeEvent{
		Type:    "log",
		Package: "scan",
		Message: msg,
	})
}

func formatScanCmd(name string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, name)
	for _, a := range args {
		if strings.ContainsAny(a, " \t\n\"") {
			parts = append(parts, `"`+a+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	return "$ " + strings.Join(parts, " ")
}

func runLoggedCommand(ctx context.Context, onEvent shareddomain.EventCallback, name string, args ...string) ([]byte, error) {
	emitScanLog(onEvent, formatScanCmd(name, args))
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if onEvent != nil && len(out) > 0 {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				emitScanLog(onEvent, line)
			}
		}
	}
	return out, err
}

func probeToolVersion(bin string, args ...string) string {
	if _, err := exec.LookPath(bin); err != nil {
		return "installed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "installed"
	}
	if m := semverExtractRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return m[1]
	}
	return "installed"
}
