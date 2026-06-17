// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package osv provides helper functions to normalize package metadata for OSV queries.
package osv

import (
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	archivemetadata "github.com/google/osv-scalibr/extractor/filesystem/language/java/archive/metadata"
	apkmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scalibr/purl"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

var (
	pythonNormalizationRegex = regexp.MustCompile(`[-_.]+`)
	goVersionSuffixRegexp    = regexp.MustCompile(`(v[0-9]+)`)
)

// Name returns the OSV-compatible package name.
func Name(pkg *extractor.Package) string {
	// Patch Go package to stdlib
	if Ecosystem(pkg).Ecosystem == osvconstants.EcosystemGo && pkg.Name == "go" {
		return "stdlib"
	}

	// Python normalization
	if Ecosystem(pkg).Ecosystem == osvconstants.EcosystemPyPI {
		return strings.ToLower(pythonNormalizationRegex.ReplaceAllLiteralString(pkg.Name, "-"))
	}

	// Maven group:artifact patch
	if metadata, ok := pkg.Metadata.(*archivemetadata.Metadata); ok {
		if metadata.ArtifactID != "" && metadata.GroupID != "" {
			return metadata.GroupID + ":" + metadata.ArtifactID
		}
	}

	// OS package patches
	if metadata, ok := pkg.Metadata.(*dpkgmetadata.Metadata); ok {
		if metadata.SourceName != "" {
			return metadata.SourceName
		}
	}
	if metadata, ok := pkg.Metadata.(*apkmetadata.Metadata); ok {
		if metadata.OriginName != "" {
			return metadata.OriginName
		}
	}

	// Go major version suffix patch from PURL subpath
	if Ecosystem(pkg).Ecosystem == osvconstants.EcosystemGo && pkg.PURL() != nil && pkg.PURL().Subpath != "" {
		match := goVersionSuffixRegexp.FindStringSubmatch(pkg.PURL().Subpath)
		if match != nil {
			return pkg.Name + "/" + match[1]
		}
	}

	// Homebrew package with source code repo
	if pkg.PURL() != nil && pkg.PURL().Type == purl.TypeBrew && pkg.SourceCode != nil {
		return strings.ToLower(pkg.SourceCode.Repo)
	}

	// GIT ecosystem with source code repo
	if Ecosystem(pkg).String() == "GIT" && pkg.SourceCode != nil && pkg.SourceCode.Repo != "" {
		return pkg.SourceCode.Repo
	}

	return pkg.Name
}

// Ecosystem returns the OSV-compatible ecosystem.
func Ecosystem(pkg *extractor.Package) osvecosystem.Parsed {
	eco := pkg.Ecosystem()

	// If ecosystem is empty and the source code repo is set, set ecosystem to GIT
	if eco.Ecosystem == "" && pkg.SourceCode != nil {
		eco = osvecosystem.MustParse("GIT")
	}

	return eco
}

// Version returns the OSV-compatible version.
func Version(pkg *extractor.Package) string {
	return pkg.Version
}

// Commit returns the OSV-compatible commit.
func Commit(pkg *extractor.Package) string {
	if pkg.SourceCode != nil {
		return pkg.SourceCode.Commit
	}
	return ""
}
