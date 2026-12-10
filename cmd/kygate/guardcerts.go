package main

// kygate guard certs: the certificates of the link between gateways and the
// Guard. The gateway sends the Guard the text it inspects before masking, so
// a Guard on another machine is reached over TLS (guard.CheckLink).

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kytherion/KyGate/internal/detect/guard"
)

const guardCertsUsage = "usage: kygate guard certs --out DIR [--host NAMES] [--days 3650] [--force]"

func guardCmd(args []string) error {
	if len(args) == 0 || args[0] != "certs" {
		return errors.New(guardCertsUsage)
	}
	fs := flag.NewFlagSet("guard certs", flag.ExitOnError)
	out := fs.String("out", "", "the directory to write the certificates to; created if needed")
	hosts := fs.String("host", "localhost,127.0.0.1", "the names and addresses gateways reach the Guard at, separated by commas")
	days := fs.Int("days", 3650, "how many days the certificates are valid")
	force := fs.Bool("force", false, "replace the certificates already in the directory")
	fs.Parse(args[1:])
	if *out == "" {
		return errors.New(guardCertsUsage)
	}
	var names []string
	for _, n := range strings.Split(*hosts, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if *days < 1 {
		return fmt.Errorf("--days must be at least 1, not %d", *days)
	}
	if _, err := os.Stat(filepath.Join(*out, guard.CAFile)); err == nil && !*force {
		// Run at every start by the Team Compose file: keep what is there.
		fmt.Printf("Certificates are already in %s; --force makes new ones.\n", *out)
		return nil
	}
	until, err := guard.WriteCerts(*out, names, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	p := func(name string) string { return filepath.Join(*out, name) }
	fmt.Printf("Wrote %s, %s, %s, %s, and %s to %s, valid until %s, for %s.\n",
		guard.CAFile, guard.ServerCertFile, guard.ServerKeyFile, guard.GatewayCertFile, guard.GatewayKeyFile,
		*out, until.Format("2006-01-02"), strings.Join(names, ", "))
	fmt.Printf("The Guard:     kygate-guard --tls-cert %s --tls-key %s --tls-client-ca %s\n", p(guard.ServerCertFile), p(guard.ServerKeyFile), p(guard.CAFile))
	fmt.Printf("The gateways:  KYGATE_GUARD_TLS_CA=%s KYGATE_GUARD_TLS_CERT=%s KYGATE_GUARD_TLS_KEY=%s\n", p(guard.CAFile), p(guard.GatewayCertFile), p(guard.GatewayKeyFile))
	return nil
}
