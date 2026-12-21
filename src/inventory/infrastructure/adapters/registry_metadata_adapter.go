package adapters

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

// RegistryMetadataAdapter hydrates package descriptions from local tools and upstream registries.
type RegistryMetadataAdapter struct{}

func NewRegistryMetadataAdapter() *RegistryMetadataAdapter {
	return &RegistryMetadataAdapter{}
}

// cleanDescription strips YAML block scalar indicators (|-, |2, |, >-, >),
// collapses multi-line descriptions into a single clean sentence, and caps length.
func cleanDescription(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "---")
	d = strings.TrimSpace(d)
	for _, prefix := range []string{"|-", "|+", "|2", "|4", "|", ">-", ">+", ">"} {
		if strings.HasPrefix(d, prefix+"\n") || strings.HasPrefix(d, prefix+" ") || d == prefix {
			d = strings.TrimSpace(strings.TrimPrefix(d, prefix))
			break
		}
	}
	lines := strings.Split(d, "\n")
	var cleanLines []string
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" {
			cleanLines = append(cleanLines, trimmed)
		}
	}
	res := strings.Join(cleanLines, " ")
	if len(res) > 220 {
		res = res[:217] + "..."
	}
	return res
}

var gcloudComponentDescriptions = map[string]string{
	"core":                         "Google Cloud CLI Core Libraries and tools",
	"bq":                           "BigQuery Command Line Tool for interactive SQL and dataset management",
	"gsutil":                       "Cloud Storage Command Line Tool for bucket and object transfers",
	"gke-gcloud-auth-plugin":       "GKE authentication plugin for kubectl client-go credentials",
	"kubectl":                      "Kubernetes command-line cluster orchestration tool",
	"kubectl-oidc":                 "kubectl plugin for OpenID Connect authentication",
	"alpha":                        "gcloud CLI Alpha release channel commands",
	"beta":                         "gcloud CLI Beta release channel commands",
	"preview":                      "gcloud CLI Preview commands",
	"cbt":                          "Cloud Bigtable Command Line Tool",
	"bigtable":                     "Cloud Bigtable local emulator",
	"cloud-sql-proxy":              "Cloud SQL Auth Proxy v2 for IAM-authenticated database connections",
	"cloud-run-proxy":              "Cloud Run local proxy for authenticated service testing",
	"pubsub-emulator":              "Cloud Pub/Sub local message broker emulator",
	"cloud-datastore-emulator":     "Cloud Datastore local emulator",
	"cloud-firestore-emulator":     "Cloud Firestore local emulator",
	"docker-credential-gcr":        "Google Container Registry Docker credential helper",
	"gcloud-crc32c":                "Google Cloud CRC32C hash verification utility",
	"bundled-python3-unix":         "Bundled Python 3 runtime for Google Cloud CLI",
	"app-engine-python":            "App Engine Python standard environment extensions",
	"app-engine-go":                "App Engine Go standard environment extensions",
	"app-engine-java":              "App Engine Java standard environment extensions",
	"anthos-auth":                  "Anthos authentication client plugin",
	"config-connector":             "Kubernetes Config Connector CLI for Google Cloud resources",
	"enterprise-certificate-proxy": "Enterprise Certificate Proxy for context-aware access",
	"spanner-cli":                  "Cloud Spanner interactive SQL command-line tool",
	"spanner-migration-tool":       "Cloud Spanner schema and data migration tool",
	"istioctl":                     "Istio service mesh configuration command-line utility",
	"nomos":                        "Anthos Config Management (nomos) CLI",
}

func (a *RegistryMetadataAdapter) EnrichDescriptions(ctx context.Context, packages []shareddomain.Package) {
	var brewNames []string
	for _, p := range packages {
		if (p.Manager == "brew" || p.Manager == "cask") && p.Description == "" && shareddomain.IsSafeIdentifier(p.Name) {
			brewNames = append(brewNames, p.Name)
		}
	}

	if len(brewNames) > 0 {
		descMap := fetchBrewDescriptions(ctx, brewNames)
		for i := range packages {
			if packages[i].Description != "" {
				continue
			}
			if desc, ok := descMap[packages[i].Name]; ok && desc != "" {
				packages[i].Description = cleanDescription(desc)
			} else if idx := strings.LastIndex(packages[i].Name, "/"); idx != -1 {
				shortName := packages[i].Name[idx+1:]
				if desc, ok := descMap[shortName]; ok && desc != "" {
					packages[i].Description = cleanDescription(desc)
				}
			}
		}
	}

	client := &http.Client{Timeout: 4 * time.Second}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for i := range packages {
		if packages[i].Description != "" || !shareddomain.IsSafeIdentifier(packages[i].Name) {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			p := packages[idx]
			mgr := strings.ToLower(p.Manager)
			var desc string

			switch mgr {
			case "skills":
				desc = fetchSkillDescription(p.Name)
			case "gcloud":
				if d, ok := gcloudComponentDescriptions[p.Name]; ok {
					desc = d
				}
			case "gem", "bundler":
				subCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				out, err := exec.CommandContext(subCtx, "gem", "specification", p.Name, "description").Output()
				cancel()
				if err == nil {
					d := cleanDescription(string(out))
					if d != "" && !strings.Contains(d, "ERROR") {
						desc = d
					}
				}
			case "npm", "pnpm", "yarn", "bun":
				reqURL := fmt.Sprintf("https://registry.npmjs.org/%s/latest", url.PathEscape(p.Name))
				if strings.HasPrefix(p.Name, "@") {
					reqURL = fmt.Sprintf("https://registry.npmjs.org/%s", p.Name)
				}
				if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
					if resp, err := client.Do(req); err == nil {
						var data struct {
							Description string `json:"description"`
						}
						_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&data)
						_ = resp.Body.Close()
						desc = cleanDescription(data.Description)
					}
				}
			case "pip", "pipx", "uv", "uvx", "poetry", "pdm":
				urls := []string{
					fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", url.PathEscape(p.Name), url.PathEscape(p.LatestVersion)),
					fmt.Sprintf("https://pypi.org/pypi/%s/json", url.PathEscape(p.Name)),
				}
				for _, reqURL := range urls {
					if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
						if resp, err := client.Do(req); err == nil {
							if resp.StatusCode == http.StatusOK {
								var data struct {
									Info struct {
										Summary string `json:"summary"`
									} `json:"info"`
								}
								_ = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&data)
								_ = resp.Body.Close()
								desc = cleanDescription(data.Info.Summary)
								if desc != "" {
									break
								}
							} else {
								_ = resp.Body.Close()
							}
						}
					}
				}
			case "cargo", "rust":
				reqURL := fmt.Sprintf("https://crates.io/api/v1/crates/%s", url.PathEscape(p.Name))
				if req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil); err == nil {
					req.Header.Set("User-Agent", "vanguard-cli/0.6.2")
					if resp, err := client.Do(req); err == nil {
						var data struct {
							Crate struct {
								Description string `json:"description"`
							} `json:"crate"`
						}
						_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&data)
						_ = resp.Body.Close()
						desc = cleanDescription(data.Crate.Description)
					}
				}
			}

			if desc != "" {
				packages[idx].Description = desc
			}
		}(i)
	}

	wg.Wait()
}

func fetchBrewDescriptions(ctx context.Context, names []string) map[string]string {
	descMap := make(map[string]string)
	if len(names) == 0 {
		return descMap
	}

	subCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	out, err := exec.CommandContext(subCtx, "brew", "info", "--json=v2", "--installed").Output()
	cancel()
	if err == nil && len(out) > 0 {
		var info struct {
			Formulae []struct {
				Name     string `json:"name"`
				FullName string `json:"full_name"`
				Desc     string `json:"desc"`
			} `json:"formulae"`
			Casks []struct {
				Token string `json:"token"`
				Desc  string `json:"desc"`
			} `json:"casks"`
		}
		if json.Unmarshal(out, &info) == nil {
			for _, f := range info.Formulae {
				if f.Desc != "" {
					descMap[f.Name] = f.Desc
					if f.FullName != "" {
						descMap[f.FullName] = f.Desc
					}
				}
			}
			for _, c := range info.Casks {
				if c.Desc != "" {
					descMap[c.Token] = c.Desc
				}
			}
		}
	}

	var missing []string
	for _, n := range names {
		if _, ok := descMap[n]; !ok {
			missing = append(missing, n)
		}
	}
	for _, pkgName := range missing {
		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		dOut, dErr := exec.CommandContext(cCtx, "brew", "desc", pkgName).Output()
		cCancel()
		if dErr != nil && len(dOut) == 0 {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(dOut))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if idx := strings.Index(line, ":"); idx != -1 {
				pkgPart := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[:idx]), " ✔"))
				descPart := strings.TrimSpace(line[idx+1:])
				if pkgPart != "" && descPart != "" {
					descMap[pkgPart] = descPart
					descMap[pkgName] = descPart
				}
			}
		}
	}

	return descMap
}

// fetchSkillDescription reads the human-readable description from the skill's SKILL.md frontmatter.
func fetchSkillDescription(name string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	for _, base := range []string{filepath.Join(home, ".agents", "skills"), filepath.Join(home, ".claude", "skills"), filepath.Join(home, ".gemini", "skills")} {
		skillFile := filepath.Join(base, name, "SKILL.md")
		data, err := os.ReadFile(skillFile)
		if err != nil {
			continue
		}
		content := string(data)
		if strings.HasPrefix(content, "---") {
			parts := strings.SplitN(content[3:], "---", 2)
			if len(parts) >= 1 {
				for _, line := range strings.Split(parts[0], "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "description:") {
						desc := strings.TrimSpace(strings.TrimPrefix(line, "description:"))
						desc = strings.Trim(desc, `"'`)
						return cleanDescription(desc)
					}
				}
			}
		}
	}
	return ""
}
