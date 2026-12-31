// Package doccheck validates GoDoc Example* coverage, doc.go bracketed link
// resolution, and README module references for ard.abcubed3.dev.
package doccheck

import (
	"errors"
	"fmt"
	"go/ast"
	"go/doc/comment"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/abcubed3/ard/tools/internal/repoctx"
)

var (
	outputCommentRe  = regexp.MustCompile(`(?i)^//\s*(unordered\s+)?output:`)
	unresolvedLinkRe = regexp.MustCompile(`\[([A-Za-z_][A-Za-z0-9_./-]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\]`)
)

type pkgInfo struct {
	importPath string
	dir        string
	symbols    map[string]bool
	imports    map[string]string
}

// Run executes GoDoc Example*, doc.go link, and README reference checks against root.
func Run(root string) error {
	modRoot := filepath.Join(root, repoctx.ModuleDir)
	pkgs, err := indexPackages(modRoot)
	if err != nil {
		return fmt.Errorf("doccheck: index packages: %w", err)
	}

	var failures []string
	sortedPaths := make([]string, 0, len(pkgs))
	for ip := range pkgs {
		sortedPaths = append(sortedPaths, ip)
	}
	sort.Strings(sortedPaths)

	for _, ip := range sortedPaths {
		info := pkgs[ip]
		if shouldSkipExampleCheck(ip) {
			continue
		}
		ok, err := hasRunnableExample(info.dir)
		if err != nil {
			failures = append(failures, fmt.Sprintf("example scan %s: %v", ip, err))
			continue
		}
		if !ok {
			failures = append(failures, fmt.Sprintf("missing runnable Example* test with // Output: in public package %s", ip))
		}
	}

	for _, ip := range sortedPaths {
		info := pkgs[ip]
		docFile := filepath.Join(info.dir, "doc.go")
		if _, err := os.Stat(docFile); err != nil {
			continue
		}
		docFailures, err := checkDocFile(docFile, info, pkgs)
		if err != nil {
			failures = append(failures, fmt.Sprintf("doc check %s: %v", docFile, err))
			continue
		}
		failures = append(failures, docFailures...)
	}

	for _, readmeRel := range []string{"README.md", filepath.Join(repoctx.ModuleDir, "README.md")} {
		readmeBytes, err := os.ReadFile(filepath.Join(root, readmeRel)) //nolint:gosec // repo-relative path
		if err != nil {
			failures = append(failures, fmt.Sprintf("read %s: %v", readmeRel, err))
		} else if !strings.Contains(string(readmeBytes), repoctx.ModulePath) {
			failures = append(failures, fmt.Sprintf("%s must reference %s", readmeRel, repoctx.ModulePath))
		}
	}

	if len(failures) > 0 {
		var b strings.Builder
		for _, f := range failures {
			fmt.Fprintf(&b, "ERROR: %s\n", f)
		}
		return errors.New(strings.TrimRight(b.String(), "\n"))
	}
	return nil
}

func shouldSkipExampleCheck(importPath string) bool {
	if importPath == repoctx.ModulePath+"/cmd" || strings.HasPrefix(importPath, repoctx.ModulePath+"/cmd/") {
		return true
	}
	for seg := range strings.SplitSeq(importPath, "/") {
		if seg == "internal" {
			return true
		}
	}
	return false
}

func isRepoPackage(ip string) bool {
	return ip == repoctx.ModulePath || strings.HasPrefix(ip, repoctx.ModulePath+"/")
}

func indexPackages(root string) (map[string]*pkgInfo, error) {
	pkgs := make(map[string]*pkgInfo)
	fset := token.NewFileSet()

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != root && (name == ".git" || name == ".jj" || name == "testdata" || name == "site" || name == "vendor" || name == "scripts" || name == "cmd") {
			return filepath.SkipDir
		}
		if p != root {
			if _, statErr := os.Stat(filepath.Join(p, "go.mod")); statErr == nil {
				return filepath.SkipDir
			}
		}

		entries, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		var goFiles []string
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
				goFiles = append(goFiles, filepath.Join(p, n))
			}
		}
		if len(goFiles) == 0 {
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		importPath := repoctx.ModulePath
		if rel != "." {
			importPath += "/" + filepath.ToSlash(rel)
		}
		info := &pkgInfo{
			importPath: importPath,
			dir:        p,
			symbols:    make(map[string]bool),
			imports:    make(map[string]string),
		}

		for _, gf := range goFiles {
			f, err := parser.ParseFile(fset, gf, nil, 0)
			if err != nil {
				return fmt.Errorf("parse %s: %w", gf, err)
			}
			for _, imp := range f.Imports {
				ip, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				alias := path.Base(ip)
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				if alias != "" && alias != "_" && alias != "." {
					info.imports[alias] = ip
				}
			}
			collectSymbols(f, info.symbols)
		}

		pkgs[importPath] = info
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pkgs, nil
}

func collectSymbols(f *ast.File, syms map[string]bool) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				syms[d.Name.Name] = true
			} else if recv := recvTypeName(d.Recv); recv != "" {
				syms[recv+"."+d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					syms[s.Name.Name] = true
					if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, field := range st.Fields.List {
							for _, fn := range field.Names {
								syms[s.Name.Name+"."+fn.Name] = true
							}
						}
					}
					if it, ok := s.Type.(*ast.InterfaceType); ok && it.Methods != nil {
						for _, m := range it.Methods.List {
							for _, mn := range m.Names {
								syms[s.Name.Name+"."+mn.Name] = true
							}
						}
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						syms[n.Name] = true
					}
				}
			}
		}
	}
}

func recvTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		expr = idx.X
	}
	if idxList, ok := expr.(*ast.IndexListExpr); ok {
		expr = idxList.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

func hasRunnableExample(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ParseComments)
		if err != nil {
			return false, err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Example") {
				continue
			}
			for _, cg := range f.Comments {
				if cg.Pos() < fn.Body.Pos() || cg.End() > fn.Body.End() {
					continue
				}
				for _, c := range cg.List {
					if outputCommentRe.MatchString(c.Text) {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

func checkDocFile(docFile string, info *pkgInfo, pkgs map[string]*pkgInfo) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, docFile, nil, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if f.Doc == nil {
		return nil, nil
	}

	var p comment.Parser
	p.LookupPackage = func(name string) (string, bool) {
		ip, ok := info.imports[name]
		return ip, ok
	}
	p.LookupSym = func(recv, name string) bool {
		if recv != "" {
			return info.symbols[recv+"."+name]
		}
		return info.symbols[name]
	}

	doc := p.Parse(f.Doc.Text())
	var failures []string

	var checkText func(texts []comment.Text)
	checkText = func(texts []comment.Text) {
		for _, t := range texts {
			switch v := t.(type) {
			case comment.Plain:
				for _, m := range unresolvedLinkRe.FindAllStringSubmatch(string(v), -1) {
					failures = append(failures, fmt.Sprintf("%s: unresolved bracketed doc link [%s]", docFile, m[1]))
				}
			case *comment.DocLink:
				if v.ImportPath != "" && isRepoPackage(v.ImportPath) {
					target, ok := pkgs[v.ImportPath]
					if !ok {
						failures = append(failures, fmt.Sprintf("%s: doc link references unknown package %q", docFile, v.ImportPath))
						continue
					}
					if v.Name != "" {
						key := v.Name
						if v.Recv != "" {
							key = v.Recv + "." + v.Name
						}
						if !target.symbols[key] {
							failures = append(failures, fmt.Sprintf("%s: doc link references unknown symbol %s.%s", docFile, v.ImportPath, key))
						}
					}
				}
			case *comment.Link:
				checkText(v.Text)
			}
		}
	}

	var checkBlocks func(blocks []comment.Block)
	checkBlocks = func(blocks []comment.Block) {
		for _, b := range blocks {
			switch v := b.(type) {
			case *comment.Paragraph:
				checkText(v.Text)
			case *comment.Heading:
				checkText(v.Text)
			case *comment.List:
				for _, item := range v.Items {
					checkBlocks(item.Content)
				}
			}
		}
	}

	checkBlocks(doc.Content)
	return failures, nil
}
