// Command attack is user 1000 inside a container, who owns /data and wants to change /etc/crowdsec.
// For "share" it is user 2000, who may change /data/conf too and wants to change a file of user 1000.
// The tests of WriteFile run it. It ends by itself after 25 seconds.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"time"
)

const (
	folder = "/data/conf"
	target = "/etc/crowdsec"
	temp   = "/*.csm-*"
)

func main() {
	end := time.Now().Add(25 * time.Second)
	// until waits for a file of WriteFile to be there, or to be gone.
	until := func(pattern string, there bool) {
		for time.Now().Before(end) {
			if found, _ := filepath.Glob(pattern); len(found) > 0 == there {
				return
			}
		}
		os.Exit(1)
	}
	swap := func() {
		_ = os.Rename(folder, "/data/old")
		_ = os.Symlink(target, folder)
	}
	switch os.Args[1] {
	case "swap": // as soon as something shows up
		until(folder+temp, true)
		swap()
	case "swap and back": // in time for the text, and back before anybody looks for it
		until(folder+temp, true)
		until(folder+temp, false)
		swap()
		until(target+temp, true)
		_ = os.Remove(folder)
		_ = os.Rename("/data/old", folder)
	case "share": // a link in place of the new file, once it is ready for the text
		for time.Now().Before(end) {
			found, _ := filepath.Glob(folder + temp)
			for _, name := range found {
				if at, err := os.Lstat(name); err == nil && at.Mode() == 0o600 {
					_ = os.Remove(name)
					_ = os.Symlink("/home/key", name)
				}
			}
		}
	case "plant": // a link at the name that a command is about to use
		for time.Now().Before(end) {
			lines, _ := filepath.Glob("/proc/[0-9]*/cmdline")
			for _, line := range lines {
				text, _ := os.ReadFile(line)
				args := bytes.Split(bytes.TrimRight(text, "\x00"), []byte{0})
				if last := string(args[len(args)-1]); bytes.Contains(text, []byte(".csm-")) {
					_ = os.Symlink("/etc/planted", last)
				}
			}
		}
	}
}
