package main

import (
	"encoding/base64"
	"math/rand"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// Forbidden text is assembled from parts, so neither this guard nor gitleaks reports its own tests.
const (
	fakeRandom = "Zk3Qv9LxT7" + "mBw2RfYh8NcJ5pDs4GaUe6"
	skipCall   = "t.Sk" + "ip("
)

func testPolicy(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("testdata/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadPolicy(t testing.TB) policy {
	t.Helper()
	p, err := parsePolicy([]byte(testPolicy(t)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckPaths(t *testing.T) {
	p := loadPolicy(t)
	cases := []struct {
		name, branch, path, want string // want: the rule that must report it, "" = allowed
	}{
		{"own service", "team/cart/SHOP-2103", "services/cart/cmd/main.go", ""},
		{"own spec", "team/cart/SHOP-2103", "docs/services/cart.md", ""},
		{"other team's service", "team/cart/SHOP-2103", "services/orders/main.go", "path-ownership"},
		{"look-alike folder", "team/cart/SHOP-2103", "services/cart-evil/x.go", "path-ownership"},
		{"the folder name as a file", "team/cart/SHOP-2103", "services/cart", "path-ownership"},
		{"allow rules are case-sensitive", "team/cart/SHOP-2103", "Services/cart/x.go", "path-ownership"},
		{"path that climbs out", "team/cart/SHOP-2103", "services/cart/../orders/x.go", "path-ownership"},
		{"shared library from a team", "team/orders/SHOP-2401", "libs/go/price/price.go", "path-ownership"},
		{"admin from a team", "team/cart/SHOP-2103", "docs/rules/style.md", "protected"},
		{"admin in another case", "team/cart/SHOP-2103", ".GitHub/workflows/ci.yml", "protected"},
		{"library", "platform/SHOP-1201", "libs/go/price/price.go", ""},
		{"other tool", "platform/SHOP-1104", "tools/newmodule/main.go", ""},
		{"the guard, although platform owns tools/", "platform/SHOP-1104", "tools/agent-guard/rules.yaml", "protected"},
		{"schema", "schema/SHOP-2104", "api/openapi/public/x.yaml", ""},
		{"library from a schema branch", "schema/SHOP-2104", "libs/go/price/price.go", "path-ownership"},
		{"rules on an admin branch", "admin/rule-order", "docs/rules/security.md", ""},
		{"status from a team", "team/cart/SHOP-2103", "docs/notes/today.md", ""},
		{"other docs from a team", "team/cart/SHOP-2103", "docs/design/a.md", "path-ownership"},
		{"workspace file from a team", "team/cart/SHOP-2103", "go.work", "path-ownership"},
		{"docs branch", "docs/handoff", "docs/partners/a.md", ""},
		{"rules on a docs branch", "docs/handoff", "docs/rules/style.md", "protected"},
		{"code on a docs branch", "docs/handoff", "libs/go/price/price.go", "path-ownership"},
		{"spec on a platform branch", "platform/x", "docs/services/orders.md", ""},
		{"rules on a platform branch", "platform/x", "docs/rules/style.md", "protected"},
		{"workspace file on an admin branch", "admin/x", "go.work", ""},
		{"status on a schema branch", "schema/x", "docs/notes/today.md", ""},
		{"service on an admin branch", "admin/rule-order", "services/orders/x.go", "path-ownership"},
		{"a file in place of the guard's folder", "platform/x", "tools/Agent-Guard", "protected"},
		{"trailing dot, which Windows drops", "platform/x", "tools/agent-guard./main.go", "path-ownership"},
		{"Windows short name", "platform/x", "tools/AGENT-~1/rules.yaml", "path-ownership"},
		{"linter settings on a platform branch", "platform/x", ".golangci.yml", "protected"},
		{"scanner rules on a platform branch", "platform/x", ".semgrep/shop.yml", "protected"},
		{"a file in place of the scanner rules", "platform/x", ".semgrep", "protected"},
		{"scanner exclusions on a platform branch", "platform/x", ".semgrepignore", "protected"},
		{"secret-scan exclusions on a platform branch", "platform/x", ".gitleaksignore", "protected"},
		{"secret-scan exclusions in another case", "platform/x", ".GitleaksIgnore", "protected"},
		{"linter settings from a team", "team/orders/SHOP-2401", ".golangci.yml", "protected"},
		{"scanner rules on an admin branch", "admin/x", ".semgrep/shop.yml", ""},
		{"secret-scan exclusions on an admin branch", "admin/x", ".gitleaksignore", ""},
		{"unknown team", "team/none/SHOP-2901", "services/orders/x.go", "branch"},
		{"team branch with a suffix", "team/orders/SHOP-3403-b-search-1-start", "services/search/main.go", ""},
		{"suffix does not change the team", "team/orders/SHOP-3403-b", "services/accounts/main.go", "path-ownership"},
		{"suffix without a dash", "team/orders/SHOP-3403b", "services/search/main.go", "branch"},
		{"empty suffix", "team/orders/SHOP-3403-", "services/search/main.go", "branch"},
		{"suffix with an empty part", "team/orders/SHOP-3403--b", "services/search/main.go", "branch"},
		{"suffix in upper case", "team/orders/SHOP-3403-B", "services/search/main.go", "branch"},
		{"suffix with another segment", "team/orders/SHOP-3403-b/c", "services/search/main.go", "branch"},
		{"suffix with a newline", "team/orders/SHOP-3403-b\n", "services/search/main.go", "branch"},
		{"team without an issue id", "team/orders/orders", "services/orders/x.go", "branch"},
		{"extra branch segment", "admin/a/b", "docs/rules/security.md", "branch"},
		{"empty branch id", "platform/", "libs/go/price/price.go", "branch"},
		{"unknown branch kind", "feature/x", "libs/go/price/price.go", "branch"},
		{"main", "main", "libs/go/price/price.go", "branch"},
		{"detached HEAD", "", "libs/go/price/price.go", "branch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantRule(t, check(p, c.branch, []change{{Path: c.path, Status: 'M'}}), c.want)
		})
	}
}

// A team branch adds its own service to go.work and changes nothing else there.
func TestCheck_TeamBranchInGoWork(t *testing.T) {
	const team, own = "team/orders/SHOP-3403-b", "\t./services/search"
	added := func(texts ...string) change {
		c := change{Path: "go.work", Status: 'M'}
		for i, s := range texts {
			c.Added = append(c.Added, line{i + 1, s})
		}
		return c
	}
	removed := added(own)
	removed.Removed = []line{{1, "\t./libs/go/price"}}
	created, deleted, linked, executable := added(own), added(own), added(own), added(own)
	created.Status, deleted.Status, linked.Link, executable.Mode = 'A', 'D', true, true
	elsewhere, otherCase := added(own), added(own)
	elsewhere.Path, otherCase.Path = "services/go.work", "GO.WORK"
	const refused = "path-ownership"
	cases := []struct {
		name, branch string
		ch           change
		want         string
	}{
		{"own service", team, added(own), ""},
		{"own service as a directive", team, added("use ./services/search"), ""},
		{"both services of the team", team, added(own, "\t./services/orders"), ""},
		{"replace", team, added("replace example.com/a => ./services/search"), refused},
		{"replace next to the own service", team, added(own, "replace example.com/a => ./services/search"), refused},
		{"line of a replace block", team, added("\texample.com/a => ./services/search"), refused},
		{"replace on the own line", team, added(own + " => ./x"), refused},
		{"opening a block", team, added("replace (", own, ")"), refused},
		{"go version", team, added("go 1.20"), refused},
		{"toolchain", team, added("toolchain go1.27.0"), refused},
		{"godebug", team, added("godebug fips140=off"), refused},
		{"another team's service", team, added("\t./services/accounts"), refused},
		{"unknown service", team, added("\t./services/new-service"), refused},
		{"look-alike", team, added("\t./services/search-evil"), refused},
		{"folder below the service", team, added("\t./services/search/x"), refused},
		{"climbing out", team, added("\t./services/search/../../libs"), refused},
		{"library", team, added("\t./libs/go/price"), refused},
		{"outside the repository", team, added("\t../search"), refused},
		{"quoted", team, added("\t\"./services/search\""), refused},
		{"comment", team, added(own + " // x"), refused},
		{"carriage return", team, added(own + "\r"), refused},
		{"empty line", team, added(own, ""), refused},
		{"a line removed", team, removed, refused},
		{"no line changed", team, added(), refused},
		{"new file", team, created, refused},
		{"deleted file", team, deleted, refused},
		{"symlink", team, linked, "link"},
		{"file mode changed too", team, executable, refused},
		{"another go.work", team, elsewhere, refused},
		{"another case", team, otherCase, refused},
		{"folder of a team without services", "team/web/SHOP-2601", added("\t./web"), refused},
		{"schema branch", "schema/x", added(own), refused},
		{"docs branch", "docs/x", added(own), refused},
		{"unknown team", "team/none/SHOP-2901", added(own), "branch"},
	}
	p := loadPolicy(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantRule(t, check(p, c.branch, []change{c.ch}), c.want)
		})
	}
}

func TestCheck_GoWorkAsAProtectedPathStaysProtected(t *testing.T) {
	p := loadPolicy(t)
	p.Protected = append(p.Protected, "go.work")
	ch := change{Path: "go.work", Status: 'M', Added: []line{{1, "\t./services/search"}}}
	wantRule(t, check(p, "team/orders/SHOP-3403", []change{ch}), "protected")
}

func TestCheck_AProtectedFolderNeedsNoStars(t *testing.T) {
	p, err := parsePolicy([]byte("protected: [docs/rules]\nbranches: [{match: '.+', paths: ['**']}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docs/rules", "docs/rules/a.md"} {
		wantRule(t, check(p, "x", []change{{Path: name, Status: 'M'}}), "protected")
	}
	wantRule(t, check(p, "x", []change{{Path: "docs/rules2", Status: 'M'}}), "")
	wantRule(t, check(p, "x", []change{{Path: ".env", Status: 'D'}}), "")
}

func TestCheck_AllowsAnyBranchWithoutChanges(t *testing.T) {
	if got := check(loadPolicy(t), "main", nil); len(got) != 0 {
		t.Fatalf("no changes must pass on main, got %v", got)
	}
}

func TestCheckContent(t *testing.T) {
	const prod, test = "libs/go/price/price.go", "libs/go/price/money_test.go"
	cases := []struct {
		name, path, added, want string
	}{
		{"private key", "libs/a.txt", "-----BEGIN EC PRIV" + "ATE KEY-----", "secret"},
		{"pkcs8 private key", "libs/a.txt", "-----BEGIN PRIV" + "ATE KEY-----", "secret"},
		{"public key", "libs/a.txt", "-----BEGIN PUBLIC KEY-----", ""},
		{"live key", prod, `k := "sk_li` + `ve_abc123"`, "secret"},
		{"live restricted key", prod, `k := "rk_li` + `ve_abc123"`, "secret"},
		{"live key in a test", test, `k := "sk_li` + `ve_abc123"`, "secret"},
		{"live prefix alone", prod, `const prefix = "sk_li` + `ve_"`, ""},
		{"random test key", prod, `k := "sk_te` + `st_` + fakeRandom + `"`, "secret"},
		{"obviously fake test key", prod, `k := "sk_te` + `st_xxxxxxxxxxxxxxxxxxxxxxxx"`, ""},
		{"aws key", prod, `k := "AKI` + `AIOSFODNN7EXAMPLE"`, "secret"},
		{"jwt", prod, "eyJ" + "hbGciOiJFUzM4NCJ9.eyJ" + "zdWIiOiJmYWtlIn0.c2lnbmF0dXJlLWZha2U", "secret"},
		{"random string", prod, `k := "` + fakeRandom + `"`, "secret"},
		{"live key after an underscore", prod, "KEY_sk_li" + "ve_abc123", "secret"},
		{"private key header in UTF-16", "libs/a.txt", strings.Join(strings.Split("-----BEGIN PRIV"+"ATE KEY-----", ""), "\x00"), "secret"},
		{"random string after an invalid byte", prod, "\xff " + fakeRandom, "secret"},
		{"long identifier", prod, "exampleShoppingCartV1ShoppingCartServiceCreateShoppingCartRequest", ""},
		{"long path", "infra/a.yaml", "docs/guides/Example-Delivery-Brief.en.docx on platform/SHOP-1304-part2b-storage", ""},
		{"alphabet, as in every JPEG", "libs/a.jpg", "CDEFGHIJSTUVWXYZcdefghijstuvwxyz", ""},
		{"random base32", prod, "JB7WY3DPEHQK5XZR2MFGCSLT" + "4NAVU6OIQ9D8B1E0RKWZHPYX3TMJ", "secret"},
		{"random string in a test", test, `k := "` + fakeRandom + `"`, ""},
		{"random string in testdata", "libs/go/price/testdata/a.json", fakeRandom, ""},
		{"checksum file", "libs/go/price/go.sum", "h1:" + fakeRandom + "=", ""},
		{"generated protobuf code", "api/gen/go/shop/x.pb.go", fakeRandom, ""},
		{"live key in generated code", "api/gen/go/shop/x.pb.go", "sk_li" + "ve_abc123", "secret"},
		{"sha-256 digest", "infra/compose.yaml", "image: x@sha256:" + strings.Repeat("0123456789abcdef", 4), ""},

		{"skip", test, "\t" + skipCall + `"later")`, "test-weakening"},
		{"skip now", test, "\ttb.Sk" + "ipNow()", "test-weakening"},
		{"skipf", test, "\tt.Sk" + `ipf("x")`, "test-weakening"},
		{"skip as a value", test, "\tskip := t.Sk" + "ip", "test-weakening"},
		{"skip on its own line", test, "\t\tSk" + `ip("x")`, "test-weakening"},
		{"build tag in a test", test, "//" + "go:build ignore", "test-weakening"},
		{"build tag in code", prod, "//" + "go:build linux", ""},
		{"gosec suppression", prod, "x() // #no" + "sec G101", "test-weakening"},
		{"gosec directive", prod, "//gosec:" + "disable G204", "test-weakening"},
		{"gitleaks suppression in docs", "libs/README.md", "x <!-- gitleaks:" + "allow -->", "test-weakening"},
		{"gitleaks suppression", prod, "x() // gitleaks:" + "allow", "test-weakening"},
		{"short semgrep suppression", "infra/a.yaml", "x: 1 # no" + "sem", "test-weakening"},
		{"the flag that ignores suppressions", "infra/a.yaml", "run: semgrep --disable-no" + "sem", ""},
		{"lint suppression", prod, "x() //" + "nolint:errcheck // why", "test-weakening"},
		{"spaced lint suppression", prod, "x() // " + "nolint", "test-weakening"},
		{"semgrep suppression", "infra/a.yaml", "x: 1 # no" + "semgrep", "test-weakening"},
		{"semgrep suppression described in docs", "libs/README.md", "never write no" + "semgrep", ""},

		{"crypto import", prod, "\t\"crypto/sha512\"", "banned-import"},
		{"bare crypto", prod, "\t\"crypto\"", "banned-import"},
		{"single-line import", prod, "import \"crypto/rand\"", "banned-import"},
		{"aliased import with a comment", prod, "\tr \"crypto/rand\" // why", "banned-import"},
		{"one-line block", prod, "import (\"crypto/md5\")", "banned-import"},
		{"no space", prod, "import\"crypto/md5\"", "banned-import"},
		{"after the package clause", prod, "package a; import \"crypto/md5\"", "banned-import"},
		{"after a comment", prod, "import /* x */ \"crypto/md5\"", "banned-import"},
		{"non-ASCII alias", prod, "\té \"crypto/md5\"", "banned-import"},
		{"blank import", prod, "\t_ \"crypto/md5\"", "banned-import"},
		{"raw-string import", prod, "\t`crypto/rand`", "banned-import"},
		{"x/crypto", prod, "\t\"golang.org/x/crypto/argon2\"", "banned-import"},
		{"crypto import in a test", test, "\t\"crypto/rand\"", "banned-import"},
		{"crypto in safecrypto", "libs/go/safecrypto/a.go", "\t\"crypto/sha512\"", ""},
		{"argon2 in safecrypto", "libs/go/safecrypto/a.go", "\t\"golang.org/x/crypto/argon2\"", ""},
		{"other x/crypto in safecrypto", "libs/go/safecrypto/a.go", "\t\"golang.org/x/crypto/nacl/box\"", "banned-import"},
		{"look-alike of safecrypto", "libs/go/safecrypto2/a.go", "\t\"crypto/sha512\"", "banned-import"},
		{"safecrypto import", prod, "\t\"github.com/example/shop/libs/go/safecrypto\"", ""},
		{"crypto path as data", prod, "\t\"crypto/rand\",", ""},
	}
	p := loadPolicy(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch := change{Path: c.path, Status: 'M', Added: []line{{7, c.added}}}
			got := check(p, "platform/SHOP-1202", []change{ch})
			wantRule(t, got, c.want)
			if c.want != "" && got[0].Line != 7 {
				t.Errorf("line = %d, want 7", got[0].Line)
			}
		})
	}
}

func TestCheck_TestWeakeningByRemoval(t *testing.T) {
	fatal := line{1, `t.Fatal("x")`}
	cases := []struct {
		name string
		ch   change
		want string
	}{
		{"deleted test file", change{Path: "libs/go/ids/a_test.go", Status: 'D'}, "test-weakening"},
		{"deleted test file in another case", change{Path: "libs/go/ids/A_TEST.go", Status: 'D'}, "test-weakening"},
		{"deleted code", change{Path: "libs/go/ids/a.go", Status: 'D'}, ""},
		{"assertion removed from money", change{Path: "libs/go/price/a_test.go", Status: 'M', Removed: []line{fatal}}, "test-weakening"},
		{"require removed from authz", change{Path: "libs/go/auth/a_test.go", Status: 'M', Removed: []line{{1, "require.NoError(t, err)"}}}, "test-weakening"},
		{"assertion reworded", change{Path: "libs/go/price/a_test.go", Status: 'M', Removed: []line{fatal}, Added: []line{{1, `t.Fatal("y")`}}}, ""},
		{"assertion commented out", change{Path: "libs/go/price/a_test.go", Status: 'M', Removed: []line{fatal}, Added: []line{{1, `// t.Fatal("x")`}}}, "test-weakening"},
		{"assertion in a block comment", change{Path: "libs/go/price/a_test.go", Status: 'M', Removed: []line{fatal}, Added: []line{{1, `/* t.Fatal("x") */`}}}, "test-weakening"},
		{"assertion replaced by a look-alike", change{Path: "libs/go/price/a_test.go", Status: 'M', Removed: []line{fatal}, Added: []line{{1, `_ = err.Error()`}}}, "test-weakening"},
		{"assertion removed elsewhere", change{Path: "libs/go/ids/a_test.go", Status: 'M', Removed: []line{fatal}}, ""},
	}
	p := loadPolicy(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantRule(t, check(p, "platform/x", []change{c.ch}), c.want)
		})
	}
}

func TestViolation_NeverPrintsTheSecret(t *testing.T) {
	ch := change{Path: "libs/a.go", Status: 'M', Added: []line{{1, fakeRandom}}}
	got := check(loadPolicy(t), "platform/x", []change{ch, {Path: "services/" + fakeRandom, Status: 'A'}})
	if len(got) != 2 {
		t.Fatalf("want the content and the file name reported, got %d", len(got))
	}
	for _, v := range got {
		if strings.Contains(v.String(), fakeRandom) {
			t.Fatal("the report contains the secret")
		}
	}
}

func TestViolation_QuotesControlCharacters(t *testing.T) {
	if s := (violation{Path: "a\n::stop-commands::t"}).String(); strings.Contains(s, "\n") {
		t.Fatalf("a file name can write its own output line: %q", s)
	}
}

func TestSecret_FindsRandomKeys(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, size := range []int{24, 32, 48} {
		missed := 0
		for range 2000 {
			key := make([]byte, size)
			_, _ = r.Read(key)
			if rule, _ := loadPolicy(t).secret("libs/a.go", "key = "+base64.StdEncoding.EncodeToString(key)); rule == "" {
				missed++
			}
		}
		if missed > 20 { // 1%
			t.Errorf("%d-byte keys: missed %d of 2000", size, missed)
		}
	}
}

func TestWeakening_WebTests(t *testing.T) {
	for text, want := range map[string]bool{"test.sk" + "ip('x')": true, "describe.on" + "ly('x')": true, "test('x')": false} {
		if rule, _ := skipped("e2e/a.spec.ts", text); (rule != "") != want {
			t.Errorf("%q: reported = %v, want %v", text, rule != "", want)
		}
	}
}

func TestWeakening_OtherLanguages(t *testing.T) {
	for _, c := range []struct {
		file, text string
		want       bool
	}{
		{"web/a.spec.ts", "xi" + "t('x', () => {})", true},
		{"web/a.ts", "exit('x')", false},
		{"web/a.spec.ts", "test.concurrent.sk" + "ip('x')", true},
		{"web/a.spec.ts", "test.sk" + "ipIf(true)('x')", true},
		{"web/a.spec.ts", "  fi" + "t('x', f)", true},
		{"web/a.spec.ts", "test('x', { sk" + "ip: true }, f)", true},
		{"web/a.ts", "// never use test.sk" + "ip here", false},
		{"web/a.ts", "model.fit(x)", false},
		{"web/list.ts", "return it.skip(5)", false},
		{"web/list.ts", "rows = it.skip(offset)", false},
		{"web/a.spec.ts", "test.sk" + "ip()", true},
		{"web/a.ts", "const t = slow ? test.sk" + "ip : test", true},
		{"web/q.test.tsx", "renderHook(() => useQuery(Q, { skip: true }))", false},
		{"tests/test_a.py", "@pytest.mark.sk" + "ip(reason='x')", true},
		{"tests/test_a.py", "    self.sk" + "ipTest('x')", true},
		{"tests/test_a.py", "@unittest.sk" + "ipIf(True, 'x')", true},
		{"tests/test_a.py", "raise unittest.Sk" + "ipTest('x')", true},
		{"tests/test_a.py", "@mark.sk" + "ip", true},
		{"tests/test_a.py", "# see pytest.sk" + "ip", false},
		{"app/a.py", "skip = rows[1:]", false},
		{"src/test/java/ATest.java", "    @Dis" + "abled(\"x\")", true},
		{"src/test/java/ATest.java", "@Test @Dis" + "abled(\"x\")", true},
		{"src/test/java/ATest.java", "@org.junit.jupiter.api.Dis" + "abled", true},
		{"src/test/java/ATest.java", "@Test(enab" + "led = false)", true},
		{"src/test/scala/ASpec.scala", "  ign" + "ore(\"works\") {", true},
		{"src/main/java/User.java", "    @Ignore", false},
		{"src/main/java/A.java", "    @JsonIgnore", false},
		{"tests/ATests.cs", "[Fact(Sk" + "ip = \"x\")]", true},
		{"tests/ATests.cs", "[Test, Ign" + "ore(\"x\")]", true},
		{"tests/ATests.cs", "x = flags[Ignore];", false},
		{"src/Row.cs", "    [Ignore]", false},
		{"src/lib.rs", "    #[ign" + "ore]", true},
		{"src/lib.rs", "#[cfg_attr(all(), ign" + "ore)]", true},
		{"tests/ATest.php", "$this->markTestSk" + "ipped('x');", true},
		{"spec/a_spec.rb", "  xi" + "t 'works' do", true},
		{"spec/a_spec.rb", "  it 'works', sk" + "ip: true do", true},
		{"spec/a_spec.rb", "  pending = Order.pending", false},
		{"spec/a_spec.rb", "  skip = rows.first", false},
		{"app/a.rb", "  skip if x", false},
	} {
		if rule, _ := skipped(c.file, c.text); (rule != "") != c.want {
			t.Errorf("%s: %q: reported = %v, want %v", c.file, c.text, rule != "", c.want)
		}
	}
}

func TestWeakening_DeletedTestFiles(t *testing.T) {
	p := loadPolicy(t)
	for file, want := range map[string]string{
		"libs/a_test.go": "test-weakening", "libs/test_a.py": "test-weakening", "libs/a.test.tsx": "test-weakening", "libs/ATest.java": "test-weakening",
		"libs/a_spec.rb": "test-weakening", "libs/__tests__/a.js": "test-weakening", "libs/ATests.cs": "test-weakening",
		"libs/Latest.java": "", "libs/contest.py": "", "libs/a.py": "",
	} {
		t.Run(file, func(t *testing.T) { wantRule(t, check(p, "platform/x", []change{{Path: file, Status: 'D'}}), want) })
	}
}

func TestWeakening_AssertionsInOtherLanguages(t *testing.T) {
	p := loadPolicy(t)
	for _, c := range []struct{ file, old, now, want string }{
		{"a.test.ts", "expect(a).toBe(1)", "// expect(a).toBe(1)", "test-weakening"},
		{"a.test.ts", "expect(a).toBe(1)", "it('should work', () => {})", "test-weakening"},
		{"a.test.ts", "it('should work', () => {", "it('works', () => {", ""},
		{"a.test.ts", "expect(a).toBe(1)", "expect(a).toBe(2)", ""},
		{"test_a.py", "    assert a == 1", "    # assert a == 1", "test-weakening"},
		{"test_a.py", "    self.assertEqual(a, 1)", "    pass", "test-weakening"},
		{"a_spec.rb", "  expect(a).to eq 1", "  # expect(a).to eq 1", "test-weakening"},
		{"ATests.cs", "a.Should().Be(1);", "", "test-weakening"},
		{"ATest.kt", "a shouldBe 1", "", "test-weakening"},
		{"ATests.swift", "XCTAssertEqual(a, 1)", "", "test-weakening"},
		{"a_test.rs", "assert_eq!(a, 1);", "", "test-weakening"},
	} {
		t.Run(c.file+" "+c.now, func(t *testing.T) {
			ch := change{Path: "libs/go/price/" + c.file, Status: 'M', Removed: []line{{1, c.old}}, Added: []line{{1, c.now}}}
			wantRule(t, check(p, "platform/x", []change{ch}), c.want)
		})
	}
}

func TestWeakening_OwnerMayDeleteTests(t *testing.T) {
	p, err := parsePolicy([]byte("owner_may_delete_tests: true\nbranches: [{match: 'owner/.+', owner: true, paths: ['**']}, {match: '.+', paths: ['**']}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	gone := []change{{Path: "a_test.go", Status: 'D'}}
	wantRule(t, check(p, "owner/x", gone), "")
	wantRule(t, check(p, "feature/x", gone), "test-weakening")
	p.OwnerMayDeleteTests = false
	wantRule(t, check(p, "owner/x", gone), "test-weakening")
}

func TestCheck_AgentSettingsAtAnyDepth(t *testing.T) {
	p := loadPolicy(t)
	for file, want := range map[string]string{
		"libs/web/.claude/settings.json": "protected", "libs/web/.Claude": "protected", "libs/.mcp.json": "protected", ".mcp.json": "protected",
		"libs/a.claude/x": "", "libs/x.mcp.json": "",
	} {
		t.Run(file, func(t *testing.T) { wantRule(t, check(p, "platform/x", []change{{Path: file, Status: 'A'}}), want) })
	}
}

func TestSecret_VendorTokensInTests(t *testing.T) {
	const random = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
	p := loadPolicy(t)
	for _, prefix := range []string{"gh" + "p_", "gh" + "s_", "github" + "_pat_", "glp" + "at-", "xo" + "xb-", "AI" + "za", "np" + "m_", "pyp" + "i-AgEI", "sk-" + "ant-", "sk-" + "proj-"} {
		if rule, _ := p.secret("libs/a_test.go", "k := \""+prefix+random+"\""); rule != "secret" {
			t.Errorf("%s... was not found", prefix)
		}
		if rule, _ := p.secret("libs/a_test.go", "k := \""+prefix+strings.Repeat("x", 40)+"\""); rule != "" {
			t.Errorf("%sxxx, an obvious fake, was reported", prefix)
		}
	}
}

func TestBannedImport_SeveralOnOneLine(t *testing.T) {
	p := loadPolicy(t)
	for text, want := range map[string]string{
		`import ("fmt"; "crypto/md5")`:         "banned-import",
		`	"fmt"; r "crypto/md5"`:               "banned-import",
		`	/* x */ "crypto/md5"`:                "banned-import",
		`import ("fmt" /* ; */; "crypto/md5")`: "banned-import",
		`return "crypto"`:                      "",
		`returned "crypto/md5"`:                "banned-import",
		`return_ "crypto/md5"`:                 "banned-import",
		`import ("fmt"; "os")`:                 "",
		`for a := "crypto/md5"; b; {`:          "",
	} {
		if rule, _ := p.bannedImport("libs/a.go", text); rule != want {
			t.Errorf("%q: rule = %q, want %q", text, rule, want)
		}
	}
}

func TestHiddenText(t *testing.T) {
	const flag, end, override, isolate, pop = "\U0001F3F4", "\U000E007F", "\u202E", "\u2067", "\u2069"
	const message = "\U000E0069\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065"
	const arabic = "\u0645\u0631\u062D\u0628\u0627"
	p := loadPolicy(t)
	for _, c := range []struct{ name, file, text, want string }{
		{"instructions in tag characters", "README.md", "Hello" + message, "hidden-text"},
		{"the same in code", "a.go", "// ok" + message, "hidden-text"},
		{"instructions in a flag", "README.md", flag + message + end, "hidden-text"},
		{"variation selectors", "README.md", "a\U000E0101\U000E0102", "hidden-text"},
		{"zero-width characters", "README.md", "a\u200B\u200C\u200B\u200C", "hidden-text"},
		{"invisible operators", "a.go", "// \u2062\u2063\u2062\u2063", "hidden-text"},
		{"selectors kept apart", "README.md", "a\uFE00\u200B\uFE01\u200B", "hidden-text"},
		{"reordered code", "a.go", "if a { // " + override + "x", "hidden-text"},
		{"forced order in a workflow", "a.yml", "run: " + override + "x", "hidden-text"},
		{"isolate left open", "a.py", "x = 1 # " + isolate + "x", "hidden-text"},
		{"isolate around a quote", "a.py", isolate + "' + x + '" + pop, "hidden-text"},
		{"invisible variable", "a.js", "const { \u3164 } = q", "hidden-text"},
		{"Arabic prose", "README.ar.md", isolate + arabic, ""},
		{"Arabic app texts", "values-ar/strings.xml", isolate + arabic, ""},
		{"Arabic texts in code", "ar.ts", "hello: '" + arabic + " " + isolate + "{name}" + pop + "',", ""},
		{"Arabic with a direction mark in code", "a.go", "s := \"\u0645\u200F\"", ""},
		{"Persian", "fa.ts", "a: '\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645'", ""},
		{"byte order mark", "a.cs", "\uFEFFusing System;", ""},
		{"flag of England", "README.md", flag + "\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067" + end, ""},
		{"ordinary emoji", "a.go", "// \u2764\uFE0F 1\uFE0F\u20E3 \U0001F468\u200D\U0001F469\u200D\U0001F467", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantRule(t, check(p, "platform/x", []change{{Path: "libs/" + c.file, Status: 'M', Added: []line{{1, c.text}}}}), c.want)
		})
	}
	if checkMessage(p, "SHOP-1 text"+message, false) == nil || checkMessage(policy{}, "text"+message, false) == nil {
		t.Error("a commit message with hidden text is allowed")
	}
	name := "libs/a" + override + "og.b"
	wantRule(t, check(p, "platform/x", []change{{Path: name, Status: 'A'}}), "hidden-text")
	wantRule(t, check(p, "platform/x", []change{{Path: name, Status: 'D'}}), "")
}

func TestAnnotation(t *testing.T) {
	v := violation{"a,b:c\n::x.go", 0, "secret", "50% is\n::stop"}
	if got, want := v.annotation(), "::error file=a%2Cb%3Ac%0A%3A%3Ax.go,line=1,title=agent-guard secret::50%25 is%0A::stop"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParsePolicy_RejectsUnsafeFiles(t *testing.T) {
	ok := testPolicy(t)
	for name, text := range map[string]string{
		"unknown key":                 ok + "extra: []\n",
		"second document":             ok + "---\nshared: []\n",
		"empty":                       "",
		"no branches":                 "protected: [a]\n",
		"branch without match":        "branches: [{paths: [a]}]\n",
		"branch without paths":        "branches: [{match: a}]\n",
		"broken pattern":              "branches: [{match: '(', paths: [a]}]\n",
		"broken subject":              "branches: [{match: a, paths: [a]}]\ncommit_subject: '('\n",
		"import without why":          "branches: [{match: a, paths: [a]}]\nbanned_imports: [{packages: [crypto]}]\n",
		"shared is everything":        "branches: [{match: a, paths: [a]}]\nshared: ['**']\n",
		"issue without pattern":       "branches: [{match: 'team/{issue}', paths: [a]}]\n",
		"every short branch is owner": "branches: [{match: '[^/]+', paths: [a], owner: true}]\n",
		"every branch is owner":       "branches: [{match: '.+', paths: [a], owner: true}]\n",
		"star inside":                 strings.Replace(ok, `"web/**"`, `"web/*/x"`, 1),
		"climbing out":                strings.Replace(ok, `"web/**"`, `"web/../**"`, 1),
		"absolute":                    strings.Replace(ok, `"web/**"`, `"/web/**"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePolicy([]byte(text)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The smallest project: every branch may change everything, except what could switch the guard off.
func TestSmallProject(t *testing.T) {
	p, err := parsePolicy([]byte("branches:\n  - match: 'owner/.+'\n    owner: true\n  - match: '.+'\n    paths: ['**']\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ branch, path, want string }{
		{"feature/x", "src/app.ts", ""},
		{"feature/x", ".agent-guard.yaml", "protected"},
		{"feature/x", ".claude/settings.json", "protected"},
		{"feature/x", ".github/workflows/ci.yml", "protected"},
		{"feature/x", "Lefthook.yml", "protected"},
		{"feature/x", "lefthook-local.yml", "protected"},
		{"feature/x", ".config/lefthook.toml", "protected"},
		{"feature/x", ".env", "secret"},
		{"feature/x", "api/.env.production", "secret"},
		{"feature/x", "certs/server.pem", "secret"},
		{"feature/x", "config/secrets/prod.json", "secret"},
		{"feature/x", "deploy/prod.env", "secret"},
		{"feature/x", ".env.example", ""},
		{"feature/x", "internal/secrets/store.go", ""},
		{"owner/x", ".agent-guard.yaml", ""},
		{"owner/x", "src/app.ts", "path-ownership"},
		{"main", "src/app.ts", "branch"},
		{"", "src/app.ts", "branch"},
	} {
		wantRule(t, check(p, c.branch, []change{{Path: c.path, Status: 'M'}}), c.want)
	}
	if err := checkMessage(p, "anything", false); err != nil {
		t.Errorf("a project without commit_subject: %v", err)
	}
	if newShellGuard(p, testRoot, testRoot, "feature/x").check("git push origin main", false) == nil {
		t.Error("push to main allowed")
	}
}

func TestCheckMessage(t *testing.T) {
	cases := []struct {
		name, msg string
		ok        bool
	}{
		{"scope and id", "feat(cart): empty old carts (SHOP-2103)", true},
		{"no scope", "fix: round down (SHOP-1202)\n\nbody", true},
		{"breaking", "feat(api)!: drop field (SHOP-1302)", true},
		{"comment line first, which git commit -m keeps", "# x\n\ndocs: x (SHOP-1103)", false},
		{"merge", "Merge remote-tracking branch 'origin/main' into admin/x", true},
		{"no id", "feat(cart): empty old carts", false},
		{"id only in the body", "feat: x\n\nSHOP-1202", false},
		{"malformed id", "feat: x (SHOP-x)", false},
		{"not conventional", "Status: #193 open (SHOP-1202)", false},
		{"unknown type", "feature: x (SHOP-1202)", false},
		{"no description", "feat: (SHOP-1202)", false},
		{"merge look-alike", "Merge my work", false},
		{"empty", "\n# only a comment\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := checkMessage(loadPolicy(t), c.msg, true); (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok = %v", err, c.ok)
			}
		})
	}
}

func TestCheckMessage_MergeSubjectNeedsAMerge(t *testing.T) {
	if checkMessage(loadPolicy(t), "Merge branch 'x'", false) == nil {
		t.Fatal("accepted without a merge in progress")
	}
}

// Whatever the path looks like, a match means a clean relative path inside the allowed folder.
func FuzzMatchAny(f *testing.F) {
	for _, s := range []string{"web/a", "web", "web/../x", "WEB/a", "/web/a", `web\a`, "web//a", "webx/a", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if !matchAny([]string{"web/**"}, p) {
			return
		}
		if !strings.HasPrefix(p, "web/") || path.Clean(p) != p || strings.Contains(p, `\`) {
			t.Fatalf("matched unsafe path %q", p)
		}
	})
}

func wantRule(t *testing.T, got []violation, want string) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("want allowed, got %v", got)
		}
		return
	}
	if !slices.ContainsFunc(got, func(v violation) bool { return v.Rule == want }) {
		t.Fatalf("want a %s violation, got %v", want, got)
	}
}
