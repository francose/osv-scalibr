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

package osv_test

import (
	"testing"

	"github.com/google/osv-scalibr/enricher/vulnmatch/internal/osv"
	"github.com/google/osv-scalibr/extractor"
	archivemetadata "github.com/google/osv-scalibr/extractor/filesystem/language/java/archive/metadata"
	apkmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	cdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx/metadata"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scalibr/purl"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

func TestEcosystem(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want osvecosystem.Parsed
	}{
		{
			name: "Standard PyPI Ecosystem",
			pkg: &extractor.Package{
				PURLType: purl.TypePyPi,
			},
			want: osvecosystem.FromEcosystem(osvconstants.EcosystemPyPI),
		},

		{
			name: "Fallback to GIT if empty and SourceCode Repo set",
			pkg: &extractor.Package{
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "https://github.com/foo/bar"},
			},
			want: osvecosystem.MustParse("GIT"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := osv.Ecosystem(tc.pkg)
			if got != tc.want {
				t.Errorf("Ecosystem() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestName(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "PyPI Normalization",
			pkg: &extractor.Package{
				PURLType: purl.TypePyPi,
				Name:     "Django_Dev.pkg",
			},
			want: "django-dev-pkg",
		},
		{
			name: "Go stdlib patch",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "go",
			},
			want: "stdlib",
		},
		{
			name: "Maven archive group:artifact",
			pkg: &extractor.Package{
				PURLType: purl.TypeMaven,
				Name:     "some-name",
				Metadata: &archivemetadata.Metadata{
					GroupID:    "com.google",
					ArtifactID: "guava",
				},
			},
			want: "com.google:guava",
		},
		{
			name: "Debian source name fallback",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "binary-name",
				Metadata: &dpkgmetadata.Metadata{
					SourceName: "source-name",
				},
			},
			want: "source-name",
		},
		{
			name: "Apk origin name fallback",
			pkg: &extractor.Package{
				PURLType: purl.TypeApk,
				Name:     "binary-name",
				Metadata: &apkmetadata.Metadata{
					OriginName: "origin-name",
				},
			},
			want: "origin-name",
		},
		{
			name: "Git Repo name for GIT Ecosystem",
			pkg: &extractor.Package{
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "https://github.com/foo/bar"},
			},
			want: "https://github.com/foo/bar",
		},
		{
			name: "Go major version suffix patch",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "github.com/go-jose/go-jose",
			},
			want: "github.com/go-jose/go-jose/v4",
		},
		{
			name: "Homebrew repo fallback",
			pkg: &extractor.Package{
				PURLType:   purl.TypeBrew,
				Name:       "homebrew-pkg",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "Foo/Bar"},
			},
			want: "foo/bar",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "Go major version suffix patch" {
				purlVal, _ := purl.FromString("pkg:golang/github.com/go-jose/go-jose@v4.1.3#v4")
				tc.pkg.Metadata = &cdxmeta.Metadata{
					PURL: &purlVal,
				}
			}

			got := osv.Name(tc.pkg)
			if got != tc.want {
				t.Errorf("Name() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "Regular package version unchanged",
			pkg: &extractor.Package{
				PURLType: purl.TypePyPi,
				Name:     "django",
				Version:  "1.20",
			},
			want: "1.20",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := osv.Version(tc.pkg)
			if got != tc.want {
				t.Errorf("Version() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCommit(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "Commit from SourceCode",
			pkg: &extractor.Package{
				SourceCode: &extractor.SourceCodeIdentifier{Commit: "abcdef"},
			},
			want: "abcdef",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := osv.Commit(tc.pkg)
			if got != tc.want {
				t.Errorf("Commit() = %v, want %v", got, tc.want)
			}
		})
	}
}
