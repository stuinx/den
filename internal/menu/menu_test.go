package menu

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

func menuApp(t *testing.T, role string) *app.App {
	t.Helper()
	dir := t.TempDir()
	st := &state.State{SchemaVersion: 2, Role: role}
	if role == "server" {
		st.Server = &state.ServerConfig{Domain: "server.example", Port: 443, Path: "/xhttp",
			Users: []state.User{{ID: "tester", UUID: "01234567-89ab-4cde-8123-456789abcdef"}}}
	} else {
		st.Client = &state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.0.2.1/24"}
	}
	path := filepath.Join(dir, "state.json")
	if err := state.Save(path, st); err != nil {
		t.Fatal(err)
	}
	return &app.App{Version: "m3-test", Txn: txn.Manager{StatePath: path}}
}

func TestDashboardBothRolesAndWideAlignment(t *testing.T) {
	t.Setenv("DEN_FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			var out bytes.Buffer
			if err := Run(context.Background(), menuApp(t, role), strings.NewReader("Q\n"), &out, false); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if !strings.Contains(text, "============ DEN "+strings.ToUpper(role)+" ============") ||
				!strings.Contains(text, "OS/Kernel/Arch") || !strings.Contains(text, "SSL 到期") ||
				strings.Contains(text, "\x1b") || strings.Contains(text, "01234567") {
				t.Fatalf("unexpected dashboard appearance")
			}
			if role == "client" && !strings.Contains(text, "geosite-lite.dat") {
				t.Fatal("missing rules status")
			}
		})
	}
	if a, b := pad("防火墙", 10), pad("foobar", 10); a != "防火墙    " || b != "foobar    " {
		t.Fatalf("misaligned fullwidth labels: %q %q", a, b)
	}
	if got := pad("e\u0301", 2); got != "e\u0301 " {
		t.Fatalf("combining mark consumed a column: %q", got)
	}
}

func TestMenuForcedColorAndPipe(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("DEN_FORCE_COLOR", "1")
	var out bytes.Buffer
	if err := Run(context.Background(), menuApp(t, "server"), strings.NewReader("3\n1\nq\nQ\n"), &out, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\x1b[") || strings.Contains(out.String(), "\x1b[2J") ||
		!strings.Contains(out.String(), "tester") || strings.Contains(out.String(), "01234567") {
		t.Fatal("incorrect forced color, cleanup, or redaction")
	}

	t.Setenv("DEN_FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "1")
	pipeIn, pipeOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeIn.Close()
	defer pipeOut.Close()
	done := make(chan error, 1)
	a := menuApp(t, "client")
	var piped bytes.Buffer
	go func() { done <- Run(context.Background(), a, pipeIn, &piped, false) }()
	if _, err := pipeOut.WriteString("3\n1\n0\nq\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(piped.String(), "\x1b") || !strings.Contains(piped.String(), "列出节点") {
			t.Fatal("piped menu did not execute list and exit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("piped menu blocked waiting for extra input")
	}
}
