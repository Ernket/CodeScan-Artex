// Command fakerg is a deterministic stand-in for ripgrep in greptool tests.
// It never inspects the filesystem; its behaviour is selected by env vars.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	if f := os.Getenv("GREPTOOL_FAKE_ARGS_FILE"); f != "" {
		payload := strings.Join(os.Args[1:], "\n") + "\nRIPGREP_CONFIG_PATH=" + os.Getenv("RIPGREP_CONFIG_PATH") + "\n"
		_ = os.WriteFile(f, []byte(payload), 0o600)
	}
	switch os.Getenv("GREPTOOL_FAKE_MODE") {
	case "flood":
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(os.Stdout, "file%06d.txt: hit %d\n", i, i); err != nil {
				os.Exit(0)
			}
			if i%100 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	case "slowflood":
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(os.Stdout, "slow%06d.txt: hit %d\n", i, i); err != nil {
				os.Exit(0)
			}
			time.Sleep(20 * time.Millisecond)
		}
	case "longline":
		fmt.Fprintln(os.Stdout, strings.Repeat("x", 300<<10))
		os.Exit(0)
	default: // "normal" or empty
		if out := os.Getenv("GREPTOOL_FAKE_OUT"); out != "" {
			fmt.Fprintln(os.Stdout, out)
		}
		code, _ := strconv.Atoi(os.Getenv("GREPTOOL_FAKE_EXIT"))
		os.Exit(code)
	}
}
