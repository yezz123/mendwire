package leak

import (
	"bytes"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
)

var errGo = errors.New("the file is not valid Go") // the parser's own error could quote it

// goLiterals finds the strings of Go code with Go's own parser.
func goLiterals(content []byte) ([]literal, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "", content, parser.SkipObjectResolution)
	if err != nil {
		return nil, errGo
	}
	var found []literal
	var above []ast.Node
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			above = above[:len(above)-1]
			return true
		}
		if text, ok := node.(*ast.BasicLit); ok && text.Kind == token.STRING {
			start := files.Position(text.Pos()).Offset
			found = append(found, literal{start, start + len(text.Value), refuseGo(above, text)})
		}
		above = append(above, node)
		return true
	})
	return found, nil
}

func refuseGo(above []ast.Node, text *ast.BasicLit) string {
	const constant = "a constant cannot come from the environment"
	for _, node := range above {
		if declared, ok := node.(*ast.GenDecl); ok && declared.Tok == token.CONST {
			return constant
		}
	}
	switch parent := above[len(above)-1].(type) {
	case *ast.ImportSpec, *ast.Field:
		return "the string is part of an import or a type"
	case *ast.CaseClause:
		return constant
	case *ast.KeyValueExpr:
		if parent.Key == ast.Expr(text) {
			return "the string is the name of a value"
		}
	}
	if bytes.ContainsAny([]byte(text.Value), "\\\n") {
		return "the string has more in it than plain text"
	}
	return ""
}

// goPackage returns the name that a file has for the package os.
func goPackage(content []byte) (string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "", content, parser.SkipObjectResolution)
	if err != nil {
		return "", errGo
	}
	name, imported := "os", ""
	for _, spec := range file.Imports {
		switch path, _ := strconv.Unquote(spec.Path.Value); {
		case path == "os" && spec.Name == nil:
			imported = "os"
		case path == "os" && spec.Name.Name != "_" && spec.Name.Name != ".":
			imported = spec.Name.Name
		case spec.Name != nil && spec.Name.Name == "os":
			name = ""
		}
	}
	if imported != "" {
		name = imported
	}
	if name == "" || declares(file, name) {
		return "", errHidden("os")
	}
	return name, nil
}

// declares reports whether a file uses a name for something of its own, such as a
// parameter. The fields of a type do not hide a package.
func declares(file *ast.File, name string) bool {
	found := false
	is := func(node ast.Node) {
		id, ok := node.(*ast.Ident)
		found = found || ok && id != nil && id.Name == name
	}
	all := func(names []*ast.Ident) {
		for _, id := range names {
			is(id)
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.StructType, *ast.InterfaceType:
			return false
		case *ast.Field:
			all(node.Names)
		case *ast.ValueSpec:
			all(node.Names)
		case *ast.TypeSpec:
			is(node.Name)
		case *ast.FuncDecl:
			if node.Recv == nil {
				is(node.Name)
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, left := range node.Lhs {
					is(left)
				}
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				is(node.Key)
				is(node.Value)
			}
		}
		return !found
	})
	return found
}

// goImport makes sure that the changed file imports os. It formats the file only
// if the one before was formatted too.
func goImport(before, changed []byte) ([]byte, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "", changed, parser.SkipObjectResolution)
	if err != nil {
		return nil, errGo
	}
	imported := slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool {
		return spec.Path.Value == `"os"` && (spec.Name == nil || spec.Name.Name != "_" && spec.Name.Name != ".")
	})
	if !imported {
		at, added := files.Position(file.Name.End()).Offset, "\n\nimport \"os\""
		for _, declared := range file.Decls {
			if list, ok := declared.(*ast.GenDecl); ok && list.Tok == token.IMPORT {
				at, added = files.Position(list.End()).Offset, "\nimport \"os\""
				if list.Lparen.IsValid() {
					at, added = files.Position(list.Lparen).Offset+1, "\n\t\"os\""
					break
				}
			}
		}
		changed = slices.Insert(slices.Clone(changed), at, []byte(added)...)
	}
	if formatted, err := format.Source(before); err == nil && bytes.Equal(formatted, before) {
		if changed, err = format.Source(changed); err != nil {
			return nil, errGo
		}
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "", changed, parser.SkipObjectResolution); err != nil {
		return nil, errGo
	}
	return changed, nil
}
