package collectors

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Fixed allowlist of read-only binaries the agent is permitted to look up and invoke
// via Env.RunReadCmd. No server-supplied binary names or command strings are permitted.
var allowedCollectorBinaries = map[string]bool{
	"brew":           true,
	"firewall-cmd":   true,
	"snap":           true,
	"flatpak":        true,
	"rpm":            true,
	"systemctl":      true,
	"manage-bde.exe": true,
	"powershell.exe": true,
	"pwsh.exe":       true,
}

// Only these two production source files may import "os/exec":
//   - internal/collectors/types.go (Env.RunReadCmd wrapper with timeout + minimal env)
//   - internal/updater/updater.go  (runs only the verified staged agent binary --self-check)
var allowedExecImportFiles = map[string]bool{
	"internal/collectors/types.go": true,
	"internal/updater/updater.go":  true,
}

// TestNoUnallowlistedCommandExecution parses every non-test Go file under agent/
// and fails if any code path imports os/exec, invokes raw process execution APIs,
// looks up an unallowlisted binary for RunReadCmd, or passes a dynamic command string.
func TestNoUnallowlistedCommandExecution(t *testing.T) {
	agentRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve agent root: %v", err)
	}

	fset := token.NewFileSet()
	var checkedFiles int

	err = filepath.WalkDir(agentRoot, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" || d.Name() == "bin" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(agentRoot, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		checkedFiles++

		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Errorf("parse %s: %v", rel, perr)
			return nil
		}

		// 1. Restrict os/exec imports to the two audited wrapper files.
		for _, imp := range file.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == "os/exec" && !allowedExecImportFiles[rel] {
				pos := fset.Position(imp.Pos())
				t.Errorf("%s:%d: forbidden import \"os/exec\" outside allowlisted files", rel, pos.Line)
			}
		}

		// 2. Track local binary variables assigned from env.LookPath("<literal>").
		binVars := map[string]string{}
		ast.Inspect(file, func(n ast.Node) bool {
			// Check for forbidden raw process-exec calls.
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if ident, ok2 := sel.X.(*ast.Ident); ok2 {
					if ident.Name == "syscall" && (sel.Sel.Name == "Exec" || sel.Sel.Name == "ForkExec" || sel.Sel.Name == "StartProcess") {
						pos := fset.Position(sel.Pos())
						t.Errorf("%s:%d: forbidden raw process exec call syscall.%s", rel, pos.Line, sel.Sel.Name)
					}
					if ident.Name == "os" && sel.Sel.Name == "StartProcess" {
						pos := fset.Position(sel.Pos())
						t.Errorf("%s:%d: forbidden raw process exec call os.StartProcess", rel, pos.Line)
					}
				}
			}

			// Record `x, err := env.LookPath("...")` assignments.
			if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Rhs) == 1 {
				if call, ok2 := assign.Rhs[0].(*ast.CallExpr); ok2 {
					if isSelectorNamed(call.Fun, "LookPath") && len(call.Args) == 1 {
						lit, ok3 := stringLiteral(call.Args[0])
						if !ok3 {
							pos := fset.Position(call.Pos())
							t.Errorf("%s:%d: LookPath argument must be a string literal in fixed allowlist", rel, pos.Line)
						} else if !allowedCollectorBinaries[lit] {
							pos := fset.Position(call.Pos())
							t.Errorf("%s:%d: LookPath(%q) is not in fixed collector allowlist", rel, pos.Line, lit)
						} else if len(assign.Lhs) >= 1 {
							if lhsIdent, ok4 := assign.Lhs[0].(*ast.Ident); ok4 {
								binVars[lhsIdent.Name] = lit
							}
						}
					}
				}
			}

			return true
		})

		// 3. Verify every env.RunReadCmd call uses a binary resolved from an allowlisted LookPath
		//    and never passes a server-supplied command string outside internal/collectors.
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !isSelectorNamed(call.Fun, "RunReadCmd") {
				return true
			}
			pos := fset.Position(call.Pos())
			if !strings.HasPrefix(rel, "internal/collectors/") {
				t.Errorf("%s:%d: RunReadCmd may only be called inside internal/collectors/", rel, pos.Line)
				return true
			}
			if len(call.Args) < 2 {
				t.Errorf("%s:%d: RunReadCmd call missing binary argument", rel, pos.Line)
				return true
			}
			if lit, ok2 := stringLiteral(call.Args[1]); ok2 {
				if !allowedCollectorBinaries[lit] {
					t.Errorf("%s:%d: RunReadCmd binary %q is not in fixed collector allowlist", rel, pos.Line, lit)
				}
			} else if ident, ok3 := call.Args[1].(*ast.Ident); ok3 {
				if _, known := binVars[ident.Name]; !known {
					t.Errorf("%s:%d: RunReadCmd binary variable %q was not resolved via allowlisted LookPath literal", rel, pos.Line, ident.Name)
				}
			} else {
				t.Errorf("%s:%d: RunReadCmd binary argument must be an allowlisted literal or LookPath result", rel, pos.Line)
			}
			return true
		})

		return nil
	})

	if err != nil {
		t.Fatalf("walk agent sources: %v", err)
	}
	if checkedFiles < 10 {
		t.Fatalf("expected to audit >= 10 Go files under %s, got %d", agentRoot, checkedFiles)
	}
	t.Logf("audited %d non-test Go source files under %s: zero unallowlisted command paths", checkedFiles, agentRoot)
}

func isSelectorNamed(expr ast.Expr, name string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name
}

func stringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	unq := strings.Trim(lit.Value, "`\"")
	return unq, true
}
