//go:build ignore

// Преобразует комментарии Go в страницы Doxygen, сохраняя сигнатуры из исходников.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"path/filepath"
	"strings"
)

func describe(group *ast.CommentGroup) string {
	var result []string
	for _, line := range strings.Split(group.Text(), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		switch {
		case strings.HasPrefix(line, "@brief "):
			result = append(result, strings.TrimPrefix(line, "@brief ")+"\n")
		case strings.HasPrefix(line, "@param["):
			mode, rest, ok := strings.Cut(line[len("@param["):], "] ")
			name, note, hasNote := strings.Cut(rest, " ")
			if !ok || !hasNote {
				log.Fatalf("Некорректный параметр: %s", line)
			}
			result = append(result, fmt.Sprintf("- <b>%s</b> [%s] — %s", name, mode, note))
		case strings.HasPrefix(line, "@return "):
			result = append(result, "\n<b>Результат.</b> "+strings.TrimPrefix(line, "@return "))
		case line != "" && line != "@file":
			result = append(result, line)
		}
	}
	return strings.Join(result, "\n")
}

func page(path string) (string, string, error) {
	source, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, source, parser.ParseComments)
	if err != nil {
		return "", "", err
	}
	id := strings.NewReplacer("/", "_", ".", "_").Replace(path)
	var body strings.Builder
	fmt.Fprintf(&body, "/** @page %s %s\n%s\n", id, path, describe(file.Doc))
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Doc == nil {
			return "", "", fmt.Errorf("%s: отсутствует описание %s", path, fn.Name)
		}
		signature := strings.TrimSpace(string(source[fset.Position(fn.Pos()).Offset:fset.Position(fn.Body.Pos()).Offset]))
		fmt.Fprintf(&body, "\n@section %s_%s %s\n@code\n%s\n@endcode\n%s\n", id, fn.Name, fn.Name, signature, describe(fn.Doc))
	}
	fmt.Fprintf(&body, "\n@section %s_source Исходный текст\n@verbinclude %s\n*/\n", id, path)
	return id, body.String(), nil
}

func main() {
	var pages, index strings.Builder
	index.WriteString("/** @mainpage Кэширующий DNS-сервер\nСлужба принимает вопросы по UDP и TCP. При промахе кэша она обращается к источнику по DNS over TLS.\n\n")
	for _, dir := range []string{"internal/resolver", "cmd/dnsserver", "cmd/dnsclient", "cmd/dnsdemo"} {
		paths, err := filepath.Glob(dir + "/*.go")
		if err != nil || len(paths) == 0 {
			log.Fatalf("Нет исходников в %s", dir)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			id, body, err := page(path)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Fprintf(&index, "- @subpage %s\n", id)
			pages.WriteString(body)
		}
	}
	fmt.Print(index.String(), "*/\n", pages.String())
}
