package core

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestScanImportsSurvivesOversizedLine(t *testing.T) {
	logs := captureLog(t)
	root := t.TempDir()
	huge := "DATA = \"" + strings.Repeat("x", 2*1024*1024) + "\"\n"
	write(t, filepath.Join(root, "gen.py"), "import requests\n"+huge+"import yaml\n")

	imports, err := ScanImports(root)
	if err != nil {
		t.Fatalf("ScanImports failed on an oversized line: %v", err)
	}

	if !imports.Production["requests"] {
		t.Errorf("import before the long line was lost: %v", imports.Production)
	}

	if !imports.Production["yaml"] {
		t.Errorf("import after the long line was lost: %v", imports.Production)
	}

	if !strings.Contains(logs.String(), "gen.py") {
		t.Errorf("warning should name the file, got log %q", logs.String())
	}
}

func TestScanImportsOversizedLineWithoutImportsIsFine(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "blob.py"), "X = \""+strings.Repeat("y", 2*1024*1024)+"\"\n")

	imports, err := ScanImports(root)
	if err != nil {
		t.Fatalf("ScanImports failed on a file with only a long line: %v", err)
	}

	if len(imports.Production) != 0 {
		t.Errorf("expected no imports, got %v", imports.Production)
	}
}

func TestScanImportsAttributeNamesSurviveOversizedLine(t *testing.T) {
	root := t.TempDir()
	huge := "DATA = \"" + strings.Repeat("x", 2*1024*1024) + "\"\n"
	write(t, filepath.Join(root, "a.py"), "import numpy as np\n"+huge+"np.array([1])\n")

	imports, err := ScanImports(root)
	if err != nil {
		t.Fatal(err)
	}

	if !imports.ProductionNames["numpy.array"] {
		t.Errorf("attribute use after the long line was lost: %v", imports.ProductionNames)
	}
}

func TestScanImportsOrdinaryFileUnchanged(t *testing.T) {
	logs := captureLog(t)
	root := t.TempDir()
	write(t, filepath.Join(root, "app.py"), "import json\nfrom fastapi import (\n    FastAPI,\n    Depends,\n)\n")

	imports, err := ScanImports(root)
	if err != nil {
		t.Fatal(err)
	}

	if !imports.Production["json"] || !imports.ProductionNames["fastapi.FastAPI"] || !imports.ProductionNames["fastapi.Depends"] {
		t.Errorf("ordinary imports changed: %v %v", imports.Production, imports.ProductionNames)
	}

	if logs.Len() != 0 {
		t.Errorf("ordinary file should not log, got %q", logs.String())
	}
}
