package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"
	"rsc.io/qr"
)

var (
	in        *bufio.Reader
	ttyFile   *os.File
	isTTY     = func(out *os.File) bool { return term.IsTerminal(int(out.Fd())) }
	termWidth = func(out *os.File) int {
		if w, _, err := term.GetSize(int(out.Fd())); err == nil && w > 0 {
			return w
		}
		if w, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && w > 0 && w <= 65535 {
			return w
		}
		return 80
	}
)

func colorEnabled(out *os.File) bool {
	return isTTY(out) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func styled(out *os.File, code, text string) string {
	if colorEnabled(out) {
		return "\033[" + code + "m" + text + "\033[0m"
	}
	return text
}

func clearScreen(out *os.File) {
	if colorEnabled(out) {
		fmt.Fprint(out, "\033[H\033[2J")
	}
}

func serviceStatus(out *os.File, running bool) string {
	if running {
		return styled(out, "32", "运行中")
	}
	return styled(out, "33", "未运行")
}

var ansiCSI = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")

// 中日韩文字、全角标点占两格，组合标记不占格，制表线按一格算。
func cellWidth(r rune) int {
	switch {
	case unicode.IsControl(r), unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case r >= 0x1100 && r <= 0x115f, r == 0x2329, r == 0x232a,
		r >= 0x2e80 && r <= 0xa4cf && r != 0x303f, r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff, r >= 0xfe10 && r <= 0xfe19, r >= 0xfe30 && r <= 0xfe6f,
		r >= 0xff01 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6,
		r >= 0x1f300 && r <= 0x1faff, r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

func displayWidth(s string) int {
	n := 0
	for _, r := range ansiCSI.ReplaceAllString(s, "") {
		n += cellWidth(r)
	}
	return n
}

// 优先整项换行，单项比终端还宽时才拆开域名或网址。
func fieldLine(out *os.File, width int, prefix string, fields ...string) {
	line := prefix
	for i, field := range fields {
		if i > 0 {
			if displayWidth(line)+3+displayWidth(field) > width {
				fmt.Fprintln(out, wrapCells(line, width))
				line = strings.Repeat(" ", displayWidth(prefix))
			} else {
				line += "   "
			}
		}
		line += field
	}
	fmt.Fprintln(out, wrapCells(line, width))
}

func wrapCells(s string, width int) string {
	if displayWidth(s) <= width {
		return s
	}
	var b strings.Builder
	col, skip := 0, 0
	for i, r := range s {
		if i < skip {
			continue
		}
		if r == '\033' {
			if loc := ansiCSI.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 {
				skip = i + loc[1]
				b.WriteString(s[i:skip])
			}
			continue
		}
		n := cellWidth(r)
		if col+n > width && col > 0 {
			b.WriteByte('\n')
			col = 0
		}
		b.WriteRune(r)
		col += n
	}
	return b.String()
}

func heading(out *os.File, text string, width int) string {
	title := styled(out, "1", wrapCells(text, width))
	if n := width - displayWidth(text) - 1; n > 0 {
		return title + " " + strings.Repeat("─", n)
	}
	return title
}

func menuTitle(out *os.File, name string) {
	fmt.Fprintln(out, heading(out, "dun "+version+" "+name, termWidth(out)))
}

func menuLine(format string, args ...any) {
	fmt.Fprintln(os.Stderr, wrapCells(fmt.Sprintf(format, args...), termWidth(os.Stderr)))
}

func footer(out *os.File, text string) {
	w := termWidth(out)
	fmt.Fprintln(out, strings.Repeat("─", w))
	fmt.Fprintln(out, wrapCells(text, w))
}

// qr.go 的强制黑白配色只适用于彩色终端。纯文本保留同样的半格图案。
func showQR(s string) {
	if colorEnabled(os.Stdout) {
		printQR(s)
		return
	}
	c, err := qr.Encode(s, qr.L)
	if err != nil {
		return
	}
	var b strings.Builder
	for y := -1; y <= c.Size; y += 2 {
		for x := -1; x <= c.Size; x++ {
			i := 0
			if c.Black(x, y) {
				i++
			}
			if c.Black(x, y+1) {
				i += 2
			}
			b.WriteRune([4]rune{'█', '▄', '▀', ' '}[i])
		}
		b.WriteByte('\n')
	}
	fmt.Print(b.String())
}

// 从终端读输入，curl | bash 启动时也能交互
func initTTY() {
	if f, err := os.Open("/dev/tty"); err == nil {
		ttyFile = f
		in = bufio.NewReader(f)
		return
	}
	in = bufio.NewReader(os.Stdin)
}

func ok(f string, a ...any) {
	fmt.Fprintf(os.Stderr, styled(os.Stderr, "32", "[成功]")+" "+f+"\n", a...)
}
func info(f string, a ...any) {
	fmt.Fprintf(os.Stderr, styled(os.Stderr, "36", "[提示]")+" "+f+"\n", a...)
}
func warn(f string, a ...any) {
	fmt.Fprintf(os.Stderr, styled(os.Stderr, "33", "[注意]")+" "+f+"\n", a...)
}
func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, styled(os.Stderr, "31", "[错误]")+" "+f+"\n", a...)
	dieExit(1)
}

var dieExit = os.Exit // 测试里换成 panic，好测 die 之后的分支

func hr() { fmt.Fprintln(os.Stderr, strings.Repeat("─", 44)) }

func ask(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	return readAnswer(def)
}

func readAnswer(def string) string {
	eofIn = nil // 只记这一次有没有读到头：终端里按过一次 Ctrl+D，后面照样能输入
	s, err := in.ReadString('\n')
	s = strings.TrimSpace(s)
	if !isTTY(os.Stderr) || (err != nil && s == "") {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil && s == "" {
		eofIn = in
		if def != "" {
			return def
		}
		die("输入中断")
	}
	if s == "" {
		return def
	}
	return s
}

func askSecret(prompt string) string {
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	if ttyFile != nil {
		b, err := term.ReadPassword(int(ttyFile.Fd()))
		fmt.Fprintln(os.Stderr)
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	s, _ := in.ReadString('\n')
	return strings.TrimSpace(s)
}

func confirm(prompt string, def bool) bool {
	d := "n"
	if def {
		d = "y"
	}
	a := strings.ToLower(ask(prompt+" (y/n)", d))
	return a == "y" || a == "yes"
}

func askInt(prompt string, def, min, max int) int {
	for {
		v, err := strconv.Atoi(ask(prompt, strconv.Itoa(def)))
		if err == nil && v >= min && v <= max {
			return v
		}
		reask("请输入 %d-%d 之间的数字", min, max)
	}
}

var eofIn *bufio.Reader // 上一次 ask 读到头的输入；测试会换 in，所以记的是哪个 reader

// 输入校验不过要重问。上一次读输入就读到了头（没有终端、stdin 读完）时 ask 只会一直给同一个默认值，直接退出，别死循环
func reask(f string, a ...any) {
	warn(f, a...)
	if in != nil && eofIn == in {
		die("输入已结束，已取消")
	}
}

// 列出选项，返回下标；-1 表示取消
func choose(items []string, def int) int {
	for i, s := range items {
		menuLine("%2d. %s", i+1, s)
	}
	footer(os.Stderr, fmt.Sprintf("0 返回   直接回车选择 %d", def))
	return readChoice(len(items), def)
}

func menuPrompt(def string) string {
	fmt.Fprint(os.Stderr, "请选择 > ")
	return readAnswer(def)
}

func readChoice(count, def int) int {
	for {
		a := menuPrompt(strconv.Itoa(def))
		n, err := strconv.Atoi(a)
		if err == nil && n == 0 {
			return -1
		}
		if err == nil && n >= 1 && n <= count {
			return n - 1
		}
		warn("输入列表里的序号")
	}
}

func pause() {
	fmt.Fprint(os.Stderr, "按回车继续...")
	in.ReadString('\n')
	if !isTTY(os.Stderr) {
		fmt.Fprintln(os.Stderr)
	}
}
