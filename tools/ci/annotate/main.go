// Command annotate turns `go test -json` output into readable test output
// plus GitHub Actions error annotations for every failed test, package and
// build, so failures show up in the check run without opening the log.
//
//	go test -json ./... | go run ./tools/ci/annotate
//
// It exits with status 1 when anything failed.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type event struct {
	Action     string
	Package    string
	Test       string
	Output     string
	ImportPath string
}

// maxLines keeps annotations short: the end of the output names the error.
const maxLines = 40

func main() {
	os.Exit(run(os.Stdin, os.Stdout))
}

func run(in *os.File, out *os.File) int {
	outputs := map[string][]string{} // key: package + "\x00" + test
	failed := false
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var e event
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &e) != nil {
			// Not JSON (for example a build error printed by go itself).
			fmt.Fprintln(out, string(line))
			continue
		}
		pkg := e.Package
		if pkg == "" {
			pkg = e.ImportPath
		}
		key := pkg + "\x00" + e.Test
		switch e.Action {
		case "output", "build-output":
			fmt.Fprint(out, e.Output)
			outputs[key] = append(outputs[key], strings.TrimRight(e.Output, "\n"))
		case "fail", "build-fail":
			failed = true
			title := "build failed: " + pkg
			if e.Action == "fail" {
				title = "FAIL " + pkg
				if e.Test != "" {
					title += "." + e.Test
				}
			}
			fmt.Fprintf(out, "::error title=%s::%s\n", escapeProperty(title), escapeData(tail(outputs[key])))
		}
	}
	if failed {
		return 1
	}
	return 0
}

func tail(lines []string) string {
	if len(lines) > maxLines {
		lines = append([]string{"..."}, lines[len(lines)-maxLines:]...)
	}
	return strings.Join(lines, "\n")
}

// escapeData and escapeProperty encode workflow command values.
func escapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}
