package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

var stdinReader = bufio.NewReader(os.Stdin)

func info(f string, a ...any) { fmt.Fprintf(os.Stderr, "· "+f+"\n", a...) }
func ok(f string, a ...any)   { fmt.Fprintf(os.Stderr, "✓ "+f+"\n", a...) }
func warn(f string, a ...any) { fmt.Fprintf(os.Stderr, "! "+f+"\n", a...) }
func fail(f string, a ...any) { fmt.Fprintf(os.Stderr, "✗ "+f+"\n", a...) }
func hr()                     { fmt.Fprintln(os.Stderr, "────────────────────────────────────────────") }

func readLine() string {
	s, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(strings.TrimRight(s, "\r\n"))
}

func ask(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	v := readLine()
	if v == "" {
		return def
	}
	return v
}

func askInt(prompt string, def, lo, hi int) int {
	for {
		v := ask(prompt, strconv.Itoa(def))
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			warn("请输入 %d 到 %d 之间的整数", lo, hi)
			continue
		}
		return n
	}
}

func confirm(prompt string, def bool) bool {
	d := "n"
	if def {
		d = "y"
	}
	v := strings.ToLower(ask(prompt+" (y/n)", d))
	return v == "y" || v == "yes"
}

func choose(items []string, def int) int {
	for i, it := range items {
		fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, it)
	}
	for {
		v := ask("选哪个（0 返回）", strconv.Itoa(def))
		if v == "0" || strings.EqualFold(v, "q") {
			return -1
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > len(items) {
			warn("请输入 0 到 %d 之间的序号", len(items))
			continue
		}
		return n - 1
	}
}

func pause() {
	fmt.Fprint(os.Stderr, "按回车继续...")
	readLine()
}
