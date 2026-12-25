package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/memory"
)

// These name the real program and a Postgres with the SQL of the example.
// `make test-memory` starts one and sets them. Without them, the tests in this
// file are skipped.
const (
	realProgram   = "MENDWIRE_TEAM_PROGRAM"
	realContainer = "MENDWIRE_TEST_CONTAINER"
	realPort      = "MENDWIRE_TEST_PORT"
	realCA        = "MENDWIRE_TEST_CA"
)

// realPassword has everything that an address has to write as a code.
const realPassword = "p@ss:w/r?d#1 %41"

// setPasswords is for the whole server, unlike the rest of what a test changes.
var setPasswords sync.Once

// realRunner starts the program that make built, with another limit for the whole
// work when it has one.
type realRunner struct{ seconds int }

func (realRunner) Available(string) bool { return true }

func (r realRunner) Run(ctx context.Context, command execx.Command) (string, error) {
	command.Name = os.Getenv(realProgram)
	if r.seconds > 0 {
		command.Stdin = secondsField.ReplaceAllString(command.Stdin, fmt.Sprintf(`"seconds":%d`, r.seconds))
	}
	return execx.System{}.Run(ctx, command)
}

var secondsField = regexp.MustCompile(`"seconds":\d+`)

// realDatabase is one that only this test uses.
type realDatabase struct {
	t              *testing.T
	name, port     string
	config, folder string
	seconds        int // for the whole work of a command, or 0 for the usual limit
}

// newDatabase copies the database that has the SQL of the example, and nothing
// else.
func newDatabase(t *testing.T) *realDatabase {
	t.Helper()
	if os.Getenv(realContainer) == "" {
		t.Skip("only make test-memory has a database")
	}
	t.Parallel()
	d := &realDatabase{t: t, name: strings.ToLower(t.Name()), port: os.Getenv(realPort), folder: t.TempDir()}
	d.config = settings(t, "version: 1\nrepositories:\n  - name: acme/web\n  - name: Acme/API\n")
	setPasswords.Do(func() {
		for _, user := range []string{"mendwire_reader", "mendwire_writer"} {
			psql(t, "postgres", "ALTER ROLE "+user+" PASSWORD '"+realPassword+"'")
		}
	})
	psql(t, "postgres", "CREATE DATABASE "+d.name+" TEMPLATE prepared")
	return d
}

// psql runs SQL as the administrator, and returns the rows.
func psql(t *testing.T, database, sql string) string {
	t.Helper()
	command := exec.Command("docker", "exec", os.Getenv(realContainer), "psql", "-qAt", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", database, "-c", sql)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", sql, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (d *realDatabase) psql(sql string) string {
	d.t.Helper()
	return psql(d.t, d.name, sql)
}

// address is what the secret of a workflow holds.
func (d *realDatabase) address(user, password, port string) string {
	address := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort("localhost", port), Path: d.name}
	return strings.ReplaceAll(address.String(), "+", "%2B")
}

// do runs a memory command as one of the users, and returns what it says.
func (d *realDatabase) do(user string, code int, args ...string) string {
	d.t.Helper()
	return d.at(d.address(user, realPassword, d.port), code, args...)
}

func (d *realDatabase) at(address string, code int, args ...string) string {
	d.t.Helper()
	app := newApp(d.t)
	app.Runner = realRunner{d.seconds}
	app.Getenv = environment(map[string]string{memoryReadVariable: address, memoryWriteVariable: address, memoryCAVariable: os.Getenv(realCA)})
	return app.do(code, append([]string{"memory", "-c", d.config}, args...)...)
}

// put makes the folder hold exactly these facts about acme/web.
func (d *realDatabase) put(facts ...memory.Fact) {
	d.t.Helper()
	if kept, err := memory.Put(d.folder, "acme/web", facts, time.Now()); err != nil || kept != len(facts) {
		d.t.Fatalf("%d of %d facts are in the folder: %v", kept, len(facts), err)
	}
}

// push stores these facts about acme/web, and returns the line about them.
func (d *realDatabase) push(facts ...memory.Fact) string {
	d.t.Helper()
	d.put(facts...)
	line, _, _ := strings.Cut(d.do("mendwire_writer", ExitOK, "push", "-i", d.folder), "\n")
	return strings.TrimPrefix(line, "acme/web: ")
}

// pull returns the facts about a repository, in the order of their texts.
func (d *realDatabase) pull(repository string) []memory.Fact {
	d.t.Helper()
	folder := d.t.TempDir()
	d.do("mendwire_reader", ExitOK, "pull", "-o", folder)
	facts, err := memory.Load(folder, repository, time.Now())
	if err != nil {
		d.t.Fatal(err)
	}
	return sorted(facts)
}

func sorted(facts []memory.Fact) []memory.Fact {
	return slices.SortedFunc(slices.Values(facts), func(a, b memory.Fact) int { return strings.Compare(a.Text, b.Text) })
}

// rows is different after any change, also after one that writes the same again.
func (d *realDatabase) rows() string {
	d.t.Helper()
	return d.psql("SELECT xmin, id, payload FROM mendwire.facts ORDER BY id")
}

// numbered returns long facts that have not one word in common.
func numbered(count, ago int) []memory.Fact {
	facts := make([]memory.Fact, count)
	for i := range facts {
		word := strings.Map(func(digit rune) rune { return digit - '0' + 'a' }, strconv.Itoa(1000+i))
		facts[i] = fact(strings.TrimSpace(strings.Repeat(fmt.Sprintf("%sx %sy %sz ", word, word, word), 16)), ago)
	}
	return facts
}

func TestTheDatabaseKeepsFactsFromRunToRun(t *testing.T) {
	d := newDatabase(t)
	// The first run ever: no table is there.
	if text := d.do("mendwire_reader", ExitOK, "pull", "-o", t.TempDir()); text != "acme/web: 0 loaded, 0 left out\nAcme/API: 0 loaded, 0 left out\n" {
		t.Errorf("the first pull says %q", text)
	}
	odd := fact("Çalışma günü: 'quotes', \"more\", \\ and $1 stay as they are 🙂", 88)
	odd.Kind, odd.File, odd.Line = memory.Data, "a folder/ö%2F*.go", 0
	facts := []memory.Fact{odd, fact("Uploads come in through POST /files.", 3), fact("The tests need a running Redis.", 0)}
	if text := d.push(facts...); text != "3 new, 0 replaced, 0 known, 0 dropped, 0 left out, 0 removed" {
		t.Errorf("the first push says %q", text)
	}
	if got := d.pull("acme/web"); !slices.Equal(got, sorted(facts)) {
		t.Errorf("they came back as %+v", got)
	}
	if got := d.pull("Acme/API"); len(got) > 0 {
		t.Errorf("another repository has %+v", got)
	}

	before := d.rows()
	if text := d.push(facts...); text != "0 new, 0 replaced, 3 known, 0 dropped, 0 left out, 0 removed" {
		t.Errorf("the second push says %q", text)
	}
	d.push(facts[1]) // what is missing in the folder stays
	if after := d.rows(); after != before {
		t.Errorf("the second push made\n%s\nof\n%s", after, before)
	}
}

func TestTheDatabaseLetsTheReaderOnlyRead(t *testing.T) {
	d := newDatabase(t)
	d.put(fact("Uploads come in through POST /files.", 3))
	contains(t, d.do("mendwire_reader", ExitError, "push", "-i", d.folder), "this user may not do that in the database")
	d.push(fact("Uploads come in through POST /files.", 3))
	before := d.rows()
	d.put(fact("Another one.", 1))
	contains(t, d.do("mendwire_reader", ExitError, "push", "-i", d.folder), "this user may not do that in the database")
	for _, sql := range []string{
		"DELETE FROM mendwire.facts", "INSERT INTO mendwire.facts (id) VALUES (gen_random_uuid())", "UPDATE mendwire.facts SET payload = NULL",
		"TRUNCATE mendwire.facts", "CREATE TABLE mendwire.mine ()", "CREATE TABLE public.mine ()", "SET ROLE mendwire_writer",
	} {
		if out := d.psql("SET SESSION AUTHORIZATION mendwire_reader; DO $$ BEGIN " + sql + "; RAISE EXCEPTION 'allowed'; EXCEPTION WHEN insufficient_privilege THEN RAISE NOTICE 'refused'; END $$"); !strings.Contains(out, "refused") {
			t.Errorf("%s: %s", sql, out)
		}
	}
	if after := d.rows(); after != before {
		t.Errorf("the reader made\n%s\nof\n%s", after, before)
	}
}

func TestTheDatabaseTakesTheLatestFactsOfAPush(t *testing.T) {
	d := newDatabase(t)
	facts := numbered(memory.MaxFacts, 80) // more than a pipe holds at once
	for i := range memory.MaxPush {
		facts[10*i].Learned = day(9)
	}
	if text := d.push(facts...); text != "20 new, 0 replaced, 0 known, 180 dropped, 0 left out, 0 removed" {
		t.Errorf("the push says %q", text)
	}
	old := func(f memory.Fact) bool { return f.Learned != day(9) }
	if got := d.pull("acme/web"); !slices.Equal(got, slices.DeleteFunc(facts, old)) {
		t.Errorf("it kept %+v", got)
	}
}

func TestTheDatabaseMakesRoomForNewFacts(t *testing.T) {
	d := newDatabase(t)
	d.push(fact("The first one.", 50))
	// Copies of it fill the database, over 30 days. Together they are more than a
	// pipe holds at once.
	d.psql(fmt.Sprintf(`INSERT INTO mendwire.facts SELECT gen_random_uuid(), vector, payload || jsonb_build_object('data', 'Copy '||n||repeat(' word', 55), 'file', 'copy/'||n, 'learned', '%s'::date + n%%30)
		FROM mendwire.facts, generate_series(1, %d) n`, day(80), memory.MaxFacts-1))
	if text := d.push(numbered(3, 1)...); text != "3 new, 0 replaced, 0 known, 0 dropped, 0 left out, 3 removed" {
		t.Errorf("the push says %q", text)
	}
	if got := d.pull("acme/web"); len(got) != memory.MaxFacts || !slices.ContainsFunc(got, func(f memory.Fact) bool { return f.Text == "The first one." }) {
		t.Errorf("it kept %d facts", len(got))
	}
	// 30, 60, ... had the first day, and three of those six are gone.
	if left := d.psql("SELECT count(*) FROM mendwire.facts WHERE payload->>'learned' = '" + day(80) + "'"); left != "3" {
		t.Errorf("%s of the oldest are left", left)
	}
}

func TestTheDatabaseForgetsOldFactsOfEveryRepository(t *testing.T) {
	d := newDatabase(t)
	d.push(fact("Alive.", 89), fact("Dying.", 88))
	d.psql(`INSERT INTO mendwire.facts SELECT gen_random_uuid(), vector, payload || '{"user_id": "repo:acme/gone"}' FROM mendwire.facts`)
	d.psql(`UPDATE mendwire.facts SET payload = payload || '{"learned": "` + day(90) + `"}' WHERE payload->>'data' = 'Dying.'`)
	contains(t, d.do("mendwire_writer", ExitOK, "push", "-i", t.TempDir(), "--repository", "acme/api"),
		"Acme/API: 0 new, 0 replaced, 0 known, 0 dropped, 0 left out, 0 removed\n", "Deleted 2 facts older than 90 days.\n")
	if left := d.psql("SELECT payload->>'user_id', payload->>'data', payload->>'expiration_date' FROM mendwire.facts ORDER BY 1"); left != "repo:acme/gone|Alive.|"+day(0)+"\nrepo:acme/web|Alive.|"+day(0) {
		t.Errorf("these are left:\n%s", left)
	}
}

func TestTheDatabaseReplacesAFactThatWasLearnedAgain(t *testing.T) {
	d := newDatabase(t)
	old := fact("Uploads come in through POST /files.", 9)
	d.push(old)
	again := old
	again.Text, again.File, again.Line, again.Learned = "uploads come in through post /FILES.", "api/new.go", 7, day(2)
	if text := d.push(again); text != "1 new, 1 replaced, 0 known, 0 dropped, 0 left out, 0 removed" {
		t.Errorf("the push says %q", text)
	}
	before := d.rows()
	if text := d.push(old); text != "0 new, 0 replaced, 1 known, 0 dropped, 0 left out, 0 removed" || d.rows() != before {
		t.Errorf("an older one is known: %q", text)
	}
	if got := d.pull("acme/web"); !slices.Equal(got, []memory.Fact{again}) {
		t.Errorf("it holds %+v", got)
	}
	again.Kind = memory.Test // says something else, even in the same words
	if text := d.push(again); !strings.HasPrefix(text, "1 new, 0 replaced") {
		t.Errorf("another kind: %q", text)
	}
}

// The words of these are the same, and what they say is the opposite. All pairs are
// in team/test/merge.test.ts.
func TestTheDatabaseKeepsFactsThatSayTheOpposite(t *testing.T) {
	d := newDatabase(t)
	facts := []memory.Fact{
		fact("The page needs role != admin.", 5), fact("The page needs role == admin.", 4),
		fact("Tokens are checked in the gateway but not in the worker.", 5), fact("Tokens are checked in the worker but not in the gateway.", 4),
	}
	d.push(facts[0], facts[2])
	if text := d.push(facts[1], facts[3]); !strings.HasPrefix(text, "2 new, 0 replaced") {
		t.Errorf("the push says %q", text)
	}
	if got := d.pull("acme/web"); !slices.Equal(got, sorted(facts)) {
		t.Errorf("it holds %+v", got)
	}
}

func TestTheDatabaseKeepsDifferentFactsAboutOneFile(t *testing.T) {
	d := newDatabase(t)
	first, elsewhere := fact("Uploads come in through POST /files.", 5), fact("Uploads come in through `POST /files`", 4)
	elsewhere.File = "api/*" // a name, and not a pattern
	second := fact("Only signed-in people can send files.", 4)
	d.push(first)
	if text := d.push(second, elsewhere); !strings.HasPrefix(text, "2 new, 0 replaced") {
		t.Errorf("the push says %q", text)
	}
	if got := d.pull("acme/web"); !slices.Equal(got, sorted([]memory.Fact{first, second, elsewhere})) {
		t.Errorf("it holds %+v", got)
	}
}

// The later one of two facts wins in every order, so a folder can come again.
func TestTheDatabaseKeepsTheLaterOfTwoFactsThatSayTheSame(t *testing.T) {
	d := newDatabase(t)
	early, middle, late := fact("Uploads come in through POST /files.", 5), fact("Uploads come in through `POST /files`", 4), fact("uploads come in through post /files", 4)
	if text := d.push(early, middle, late); text != "1 new, 0 replaced, 2 known, 0 dropped, 0 left out, 0 removed" {
		t.Errorf("the push says %q", text)
	}
	before := d.rows()
	d.push(early, middle, late)
	d.push(early)
	if after := d.rows(); after != before {
		t.Errorf("the next push made\n%s\nof\n%s", after, before)
	}
	if got := d.pull("acme/web"); !slices.Equal(got, []memory.Fact{late}) {
		t.Errorf("it holds %+v", got)
	}
}

func TestTheDatabaseDoesNotTrustTheFolder(t *testing.T) {
	d := newDatabase(t)
	good := fact("Uploads come in through POST /files.", 3)
	keyed := fact("The token is ghp_0123456789abcdefghij.", 2)
	file := func(repository string, facts ...memory.Fact) string {
		return encode(t, map[string]any{"version": 1, "repository": repository, "facts": facts})
	}
	put := func(name, content string) {
		t.Helper()
		if _, err := memory.Put(d.folder, name, []memory.Fact{good}, time.Now()); err != nil {
			t.Fatal(err)
		}
		before, _ := filepath.Glob(filepath.Join(d.folder, "*.json"))
		for _, path := range before {
			if strings.Contains(read(t, path), `"repository": "`+name+`"`) {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	zero := good
	zero.Text = "A zero \x00 byte."
	put("evil/other", file("evil/other", good))
	put("acme/web", file("acme/web", good, keyed, zero))
	put("Acme/API", file("evil/other", good)) // the name of the file lies
	contains(t, d.do("mendwire_writer", ExitError, "push", "-i", d.folder), "acme/web: 2 new, 0 replaced, 0 known, 0 dropped, 1 left out, 0 removed\n",
		"Acme/API: the memory file is of no use: it is about another repository\n", "Ignored 1 file about something else.\n")
	put("Acme/API", `{"version": 1, "repos`)
	contains(t, d.do("mendwire_writer", ExitError, "push", "-i", d.folder), "acme/web: 0 new, 0 replaced, 2 known", "Acme/API: the memory file is of no use: it is broken")
	if owners := d.psql("SELECT payload->>'user_id', count(*) FROM mendwire.facts GROUP BY 1"); owners != "repo:acme/web|2" {
		t.Errorf("it holds facts about\n%s", owners)
	}
	if dump := d.psql("SELECT * FROM mendwire.facts"); strings.Contains(dump, "ghp_") {
		t.Errorf("it holds the key: %s", dump)
	}
}

func TestTheDatabaseTakesTwoPushesAtOnce(t *testing.T) {
	d := newDatabase(t) // mem0 has not made its tables yet
	facts := numbered(12, 2)
	d.put(facts...)
	var both sync.WaitGroup
	for range 4 {
		both.Go(func() { d.do("mendwire_writer", ExitOK, "push", "-i", d.folder) })
	}
	both.Wait()
	if got := d.pull("acme/web"); !slices.Equal(got, facts) {
		t.Errorf("it holds %d facts: %+v", len(got), got)
	}
}

// A push that breaks can leave a fact twice, but never loses one. The next push
// puts it right.
func TestTheDatabaseSurvivesAPushThatBreaks(t *testing.T) {
	d := newDatabase(t)
	old := numbered(3, 9)
	d.push(old...)
	d.sleepOn("NEW.payload->>'data' LIKE 'baabx%'", 30)
	facts := numbered(3, 1)
	d.put(facts...)
	said := make(chan string)
	go func() { said <- d.do("mendwire_writer", ExitError, "push", "-i", d.folder) }()
	d.waitFor(sleeping)
	d.end()
	text := <-said
	contains(t, text, "acme/web: not finished\n", "the server of the database ended the connection")
	d.hidden(text)
	for _, fact := range old {
		if d.psql("SELECT count(*) > 0 FROM mendwire.facts WHERE payload->>'data' = '"+fact.Text+"'") != "t" {
			t.Errorf("%q is lost", fact.Text)
		}
	}
	d.psql("DROP FUNCTION slow CASCADE")
	d.push(facts...)
	if got := d.pull("acme/web"); !slices.Equal(got, facts) {
		t.Errorf("it holds %+v", got)
	}
}

// sleepOn makes the database slow to store some facts.
func (d *realDatabase) sleepOn(condition string, seconds int) {
	d.t.Helper()
	d.psql(fmt.Sprintf(`CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(%d); RETURN NULL; END';
		CREATE TRIGGER slow AFTER INSERT ON mendwire.facts FOR EACH ROW WHEN (%s) EXECUTE FUNCTION slow()`, seconds, condition))
}

// waitFor waits until a count in the database is not zero.
func (d *realDatabase) waitFor(count string) {
	d.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); d.psql("SELECT count(*) FROM "+count) == "0"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			d.t.Fatalf("nothing came: %s", count)
		}
	}
}

// end closes all connections to the database, as a server does that stops.
func (d *realDatabase) end() {
	d.t.Helper()
	d.psql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
}

const (
	sleeping = "pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'"
	locked   = "pg_locks JOIN pg_database d ON d.oid = database WHERE datname = current_database() AND locktype = 'advisory' AND granted"
)

// network stands between a program and the database, and can go down. Then neither
// side hears anything any more, not even that the other one is gone.
type network struct {
	port string
	down chan struct{}
}

func newNetwork(t *testing.T) *network {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &network{port: strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), down: make(chan struct{})}
	var mu sync.Mutex
	open := []net.Conn{}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		_ = listener.Close()
		for _, side := range open {
			_ = side.Close()
		}
	})
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", "127.0.0.1:"+os.Getenv(realPort))
			if err != nil {
				_ = client.Close()
				return
			}
			mu.Lock()
			open = append(open, client, server)
			mu.Unlock()
			go n.carry(server, client)
			go n.carry(client, server)
		}
	}()
	return n
}

// carry never closes the other side, because nobody would tell it.
func (n *network) carry(to, from net.Conn) {
	data := make([]byte, 64<<10)
	for {
		count, err := from.Read(data)
		select {
		case <-n.down:
			return
		default:
		}
		if err != nil {
			return
		}
		if _, err := to.Write(data[:count]); err != nil {
			return
		}
	}
}

// The server keeps the lock of a client that vanished, until it has been quiet for
// two minutes, or here for the few seconds that the whole work may take.
func TestTheDatabaseIsFreeAgainAfterAPushVanished(t *testing.T) {
	d := newDatabase(t)
	d.push(fact("Uploads come in through POST /files.", 3))
	d.sleepOn("NEW.payload->>'data' LIKE 'baaax%'", 2)
	facts := numbered(2, 1)
	d.put(facts...)
	vanishing, network := *d, newNetwork(t)
	vanishing.port, vanishing.seconds = network.port, 15
	said := make(chan string)
	go func() { said <- vanishing.do("mendwire_writer", ExitError, "push", "-i", d.folder) }()
	d.waitFor(sleeping)
	close(network.down)
	if d.psql("SELECT count(*) FROM "+locked) != "1" {
		t.Fatal("the push that vanished has no lock")
	}
	d.seconds = 30
	d.do("mendwire_writer", ExitOK, "push", "-i", d.folder)
	contains(t, <-said, "acme/web: not finished\n", "the work in the database took too long")
	if got := d.pull("acme/web"); !slices.Equal(got, sorted(append(facts, fact("Uploads come in through POST /files.", 3)))) {
		t.Errorf("it holds %+v", got)
	}
}

func TestTheDatabaseSaysThatAnotherPushIsAtWork(t *testing.T) {
	d := newDatabase(t)
	d.put(fact("Uploads come in through POST /files.", 3))
	d.seconds = 4
	var other sync.WaitGroup
	other.Go(func() {
		d.psql("BEGIN; SELECT pg_advisory_xact_lock(hashtext('mendwire')); SELECT pg_sleep(8); COMMIT")
	})
	d.waitFor(locked)
	contains(t, d.do("mendwire_writer", ExitError, "push", "-i", d.folder), "acme/web: not finished\n", "another push is at work in the database: try again later")
	other.Wait()
	d.seconds = 0
	d.do("mendwire_writer", ExitOK, "push", "-i", d.folder)
}

func TestTheDatabaseStoresWhatItCanInItsTime(t *testing.T) {
	d := newDatabase(t)
	d.push(fact("Uploads come in through POST /files.", 3))
	d.sleepOn("NEW.payload->>'user_id' = 'repo:acme/api'", 30)
	facts := numbered(2, 1)
	d.put(facts...)
	if _, err := memory.Put(d.folder, "Acme/API", facts, time.Now()); err != nil {
		t.Fatal(err)
	}
	d.seconds = 15
	text := d.do("mendwire_writer", ExitError, "push", "-i", d.folder)
	contains(t, text, "acme/web: 2 new, 0 replaced, 0 known", "Acme/API: not finished\n", "the work in the database took too long")
	d.hidden(text)

	d.seconds = 0
	said := make(chan string)
	go func() { said <- d.do("mendwire_writer", ExitError, "push", "-i", d.folder) }()
	d.waitFor(sleeping + " AND query_start > now() - interval '3 seconds'")
	d.end()
	text = <-said
	contains(t, text, "acme/web: 0 new, 0 replaced, 2 known", "Acme/API: not finished\n", "the server of the database ended the connection")
	d.hidden(text)
	if got := d.pull("acme/web"); len(got) != 3 {
		t.Errorf("it holds %+v", got)
	}
	d.psql("DROP FUNCTION slow CASCADE")
	contains(t, d.do("mendwire_writer", ExitOK, "push", "-i", d.folder), "acme/web: 0 new, 0 replaced, 2 known", "Acme/API: 2 new")
}

// GitHub knows what people decided, and the database has the same.
func TestTheDatabaseHoldsTheDecisionsOfTheLastPublish(t *testing.T) {
	d := newDatabase(t)
	folder := t.TempDir()
	push := func(want string) {
		t.Helper()
		line, _, _ := strings.Cut(d.do("mendwire_writer", ExitOK, "push", "-i", d.folder, "--decisions", folder), "\n")
		if line != "acme/web: "+want {
			t.Errorf("the push says %q, want %q", line, want)
		}
	}
	holds := func(want ...memory.Fact) {
		t.Helper()
		if got := d.pull("acme/web"); !slices.Equal(got, sorted(want)) {
			t.Errorf("it holds %+v", got)
		}
	}
	learned, first, second := fact("Uploads come in through POST /files.", 3), decision(1, 9), decision(2, 4)
	d.put(learned, decision(666, 0)) // the run cannot add one
	push("1 new, 0 replaced, 0 known, 0 dropped, 0 left out, 0 removed")
	decide(t, folder, "acme/web", first, second)
	push("2 new, 0 replaced, 1 known, 0 dropped, 0 left out, 0 removed")
	holds(learned, first, second)
	before := d.rows()
	push("0 new, 0 replaced, 3 known, 0 dropped, 0 left out, 0 removed")
	if d.rows() != before {
		t.Error("the same decisions changed the database")
	}

	changed := first
	changed.Text = "The update of `next` to `16.0.1` was closed without merging. `ana` wrote: \"not before March\""
	decide(t, folder, "acme/web", changed)
	push("1 new, 1 replaced, 1 known, 0 dropped, 0 left out, 1 removed") // the second one is open again
	holds(learned, changed)

	// Without a file nobody knows, and with an empty one there is none.
	known := folder
	folder = t.TempDir()
	push("0 new, 0 replaced, 1 known, 0 dropped, 0 left out, 0 removed")
	folder = filepath.Join(folder, "nowhere")
	push("0 new, 0 replaced, 1 known, 0 dropped, 0 left out, 0 removed")
	holds(learned, changed)
	folder = known
	decide(t, folder, "acme/web")
	push("0 new, 0 replaced, 1 known, 0 dropped, 0 left out, 1 removed")
	holds(learned)
}

func TestTheDatabaseHasRoomOfItsOwnForDecisions(t *testing.T) {
	d := newDatabase(t)
	decisions, folder := make([]memory.Fact, memory.MaxDecisions), t.TempDir()
	for i := range decisions {
		decisions[i] = decision(i+1, 80)
	}
	decide(t, folder, "acme/web", decisions...)
	d.put(numbered(memory.MaxPush+5, 1)...)
	contains(t, d.do("mendwire_writer", ExitOK, "push", "-i", d.folder, "--decisions", folder), "acme/web: 40 new, 0 replaced, 0 known, 5 dropped, 0 left out, 0 removed\n")
	if got := len(d.pull("acme/web")); got != memory.MaxDecisions+memory.MaxPush {
		t.Errorf("%d facts came back", got)
	}
}

// share stores the facts of some repositories, lets some hours pass, and pushes again. It
// returns the lines of the summary with what the repositories share.
func (d *realDatabase) share(hours int, repositories map[string][]memory.Fact) []string {
	d.t.Helper()
	config := []string{"version: 1", "repositories:"}
	for name, facts := range repositories {
		config = append(config, "  - name: "+name)
		if _, err := memory.Put(d.folder, name, facts, time.Now()); err != nil {
			d.t.Fatal(err)
		}
	}
	d.config = settings(d.t, strings.Join(config, "\n")+"\n")
	summary := filepath.Join(d.t.TempDir(), "summary.md")
	push := []string{"push", "-i", d.folder, "--summary", summary}
	d.do("mendwire_writer", ExitOK, push...)
	d.age(hours)
	rows := d.rows()
	contains(d.t, d.do("mendwire_writer", ExitOK, push...), " 0 new,")
	if d.rows() != rows {
		d.t.Error("the search changed the database")
	}
	lines := strings.Split(read(d.t, summary), "\n")
	return slices.DeleteFunc(lines, func(line string) bool { return !strings.HasPrefix(line, "- ") })
}

// age makes all that is stored some hours older.
func (d *realDatabase) age(hours int) {
	d.t.Helper()
	d.psql(fmt.Sprintf(`UPDATE mendwire.facts SET payload = jsonb_set(payload, '{createdAt}', to_jsonb(to_char((payload->>'createdAt')::timestamptz AT TIME ZONE 'UTC' - interval '%d hours', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))`, hours))
}

// What the summary lists is only an idea for people, so the database stays as it is.
func TestTheDatabaseFindsFactsThatRepositoriesShare(t *testing.T) {
	d := newDatabase(t)
	style := func(text string) memory.Fact { f := fact(text, 1); f.Kind = memory.Style; return f }
	repositories := map[string][]memory.Fact{
		"acme/web":  {fact("Every route of Bluebird is behind the login of the gateway.", 3), fact("The tests need a running Redis.", 2), style("Dates are written by hand.")},
		"Acme/API":  {fact("Every route of Bluebird is behind the gateway's login.", 2), fact("The tests need a running Redis", 2)},
		"acme/shop": {fact("Every route is behind the login of the gateway.", 1), fact("Dates are written by hand.", 1)},
		"acme/mail": {fact("Mails go out through a queue.", 1), style("Dates are written by hand.")},
	}
	if lines := d.share(1, repositories); len(lines) > 0 {
		t.Errorf("facts from an hour ago are in the list: %q", lines)
	}
	lines := d.share(24, repositories)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "- entry, in `Acme/API`, `acme/shop`, `acme/web`: Every route ") {
		t.Errorf("it shows %q", lines)
	}
	text := d.do("mendwire_writer", ExitOK, "push", "-i", d.folder)
	contains(t, text, "Several repositories share 1 fact.")
	if strings.Contains(text, "Bluebird") {
		t.Errorf("the log shows a fact: %s", text)
	}
	// With fewer repositories than that, nobody has to look.
	if text := d.do("mendwire_writer", ExitOK, "push", "-i", d.folder, "--repository", "acme/web", "--repository", "acme/api"); strings.Contains(text, "hare") {
		t.Errorf("two repositories: %s", text)
	}

	// An agent can learn the same again every day. The fact is as old as before.
	again := fact("Every route of Bluebird is behind the login of the gateway!", 0)
	again.Text = "Every route of Bluebird is behind the login of the `gateway`."
	repositories["acme/web"] = []memory.Fact{again}
	if _, err := memory.Put(d.folder, "acme/web", repositories["acme/web"], time.Now()); err != nil {
		t.Fatal(err)
	}
	contains(t, d.do("mendwire_writer", ExitOK, "push", "-i", d.folder), "acme/web: 1 new, 1 replaced", "Several repositories share 1 fact.")
}

// Many repositories with many facts that are alike once took more memory than a
// computer has. Now only the closest one of each repository counts, and the copies of one
// repository must not hide the others.
func TestTheDatabaseFindsAFactBehindManyCopies(t *testing.T) {
	d := newDatabase(t)
	const text = "Every route is behind the login of the gateway"
	copies := func(word string) []memory.Fact {
		facts := make([]memory.Fact, memory.MaxPush)
		for i := range facts {
			facts[i] = fact(fmt.Sprintf("%s %s%d", text, word, i), 1)
		}
		return facts
	}
	lines := d.share(24, map[string][]memory.Fact{
		"acme/web": {fact(text+".", 1)}, "Acme/API": copies("a"), "acme/shop": copies("b"), "acme/mail": {fact(text+" of the office", 1)},
	})
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "- entry, in `Acme/API`, `acme/mail`, `acme/shop`, `acme/web`: Every route ") {
		t.Errorf("it shows %q", lines)
	}
}

// Two that are like a third one do not have to be like each other.
func TestTheDatabaseFindsAFactBetweenTwoOthers(t *testing.T) {
	d := newDatabase(t)
	lines := d.share(24, map[string][]memory.Fact{
		"acme/web":  {fact("Handlers read the user from the header X-User-Id.", 1)},
		"Acme/API":  {fact("Handlers read the user from the header X-User-Id, which our gateway sets after login.", 1)},
		"acme/shop": {fact("All handlers read the user from the header X-User-Id and never trust any cookie.", 1)},
	})
	if want := "- entry, in `Acme/API`, `acme/shop`, `acme/web`: Handlers read the user from the header X-User-Id."; len(lines) != 1 || lines[0] != want {
		t.Errorf("it shows %q", lines)
	}
}

// The facts are stored by then, so this is no reason for a red workflow.
func TestTheDatabaseStoresFactsThatNobodyCanCompare(t *testing.T) {
	d := newDatabase(t)
	same := []memory.Fact{fact("Uploads come in through POST /files.", 1)}
	if lines := d.share(24, map[string][]memory.Fact{"acme/web": same, "Acme/API": same, "acme/shop": same}); len(lines) != 1 {
		t.Fatalf("it shows %q", lines)
	}
	d.seconds = 12
	for name, tt := range map[string]struct{ does, want string }{
		"slow":  {"PERFORM pg_sleep(30)", "the work in the database took too long"},
		"wrong": {"RAISE EXCEPTION ''some_facts of mendwire_writer''", "the database failed with the code P0001"},
	} {
		d.psql("CREATE OR REPLACE FUNCTION mendwire.far(vector, vector) RETURNS float8 LANGUAGE plpgsql AS 'BEGIN " + tt.does + "; RETURN 0; END'; " +
			"DROP OPERATOR IF EXISTS mendwire.<#> (vector, vector); CREATE OPERATOR mendwire.<#> (FUNCTION = mendwire.far, LEFTARG = vector, RIGHTARG = vector)")
		text := d.do("mendwire_writer", ExitOK, "push", "-i", d.folder)
		contains(t, text, "acme/shop: 0 new, 0 replaced, 1 known", "Nobody looked for facts that several repositories share: ", tt.want+"\n")
		d.hidden(text)
		if count := d.psql("SELECT count(*) FROM mendwire.facts"); count != "3" {
			t.Errorf("%s: %s facts are stored", name, count)
		}
	}
}

// hidden checks that a text shows no part of the address.
func (d *realDatabase) hidden(text string) {
	d.t.Helper()
	for _, part := range []string{"p@ss", "p%40ss", "mendwire_reader", "mendwire_writer", "nobody", "localhost", "127.0.0.1", "::1", d.name, "gone_database"} {
		if strings.Contains(text, part) {
			d.t.Errorf("%q is shown in: %s", part, text)
		}
	}
}

func TestTheDatabaseGivesAClearErrorWithoutItsAddress(t *testing.T) {
	d := newDatabase(t)
	port := os.Getenv(realPort)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	gone := *d
	gone.name = "gone_database"
	empty := *d
	empty.name = "empty_" + d.name
	psql(t, "postgres", "CREATE DATABASE "+empty.name)
	// The roles of the SQL have their search path in every database.
	for name, tt := range map[string]struct{ address, want string }{
		"a wrong password": {d.address("mendwire_reader", "wrong p@ss", port), "refused the user or the password"},
		"an unknown user":  {d.address("nobody", realPassword, port), "refused the user or the password"},
		"no database":      {gone.address("mendwire_writer", realPassword, port), "has no database with this name"},
		"no SQL":           {empty.address("mendwire_writer", realPassword, port), "is not set up for this user"},
		"no server":        {d.address("mendwire_writer", realPassword, closed), "cannot be reached"},
	} {
		for _, args := range [][]string{{"pull", "-o", t.TempDir()}, {"push", "-i", t.TempDir()}} {
			text := d.at(tt.address, ExitError, args...)
			contains(t, text, tt.want)
			d.hidden(text)
			if t.Failed() {
				t.Fatalf("%s: %s", name, text)
			}
		}
	}
}

// The SQL can run again, also after mem0 made its tables.
func TestTheDatabaseCanBeSetUpAgain(t *testing.T) {
	d := newDatabase(t)
	good := fact("Uploads come in through POST /files.", 3)
	d.push(good)
	sql, err := os.ReadFile("../../examples/central-with-memory/memory.sql")
	if err != nil {
		t.Fatal(err)
	}
	// A copy of a database does not have its rights, so only here nobody else gets in.
	d.psql(string(sql))
	d.push(good, fact("The tests need a running Redis.", 1))
	if got := d.pull("acme/web"); len(got) != 2 {
		t.Errorf("it holds %+v", got)
	}
	// Without the last part of the SQL, every user of the server could connect.
	if rights := d.psql("SELECT r, has_database_privilege(r, current_database(), 'CONNECT'), has_database_privilege(r, current_database(), 'TEMP') FROM unnest('{public,mendwire_reader,mendwire_writer}'::text[]) r"); rights != "public|f|f\nmendwire_reader|t|f\nmendwire_writer|t|f" {
		t.Errorf("the users have the rights\n%s", rights)
	}
	// Everything a stranger could look at is a fact, its numbers or a table of mem0.
	var payload map[string]any
	if err := json.Unmarshal([]byte(d.psql("SELECT payload FROM mendwire.facts WHERE payload->>'kind' = 'entry' ORDER BY payload->>'learned' LIMIT 1")), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["user_id"] != "repo:acme/web" || payload["proof"] != good.Proof || payload["data"] != good.Text {
		t.Errorf("a fact is stored as %v", payload)
	}
}

// docs/memory-database.md tells people how to forget what is known about a repository.
func TestTheDatabaseForgetsARepository(t *testing.T) {
	d := newDatabase(t)
	d.push(fact("Uploads come in through POST /files.", 5))
	d.push(fact("Uploads come in through `POST /files`", 4), fact("The Blue Lantern sells \"Paper Stars\" to customers in New York.", 4)) // mem0 looks for names
	d.psql("INSERT INTO mendwire.facts SELECT gen_random_uuid(), vector, payload || '{\"user_id\": \"repo:acme/api\", \"data\": \"Stays.\"}' FROM mendwire.facts LIMIT 1")
	page := read(t, "../../docs/memory-database.md")
	forget := "DELETE FROM mendwire.facts WHERE payload->>'user_id' = 'repo:acme/web';"
	contains(t, page, forget, "TRUNCATE mendwire.facts;")
	d.psql(forget)
	if left := d.psql("SELECT payload->>'data' FROM mendwire.facts"); left != "Stays." {
		t.Errorf("these are left: %s", left)
	}
	d.psql("TRUNCATE mendwire.facts;")
	for table := range strings.Lines(d.psql("SELECT table_name FROM information_schema.tables WHERE table_schema = 'mendwire' ORDER BY 1")) {
		table = strings.TrimSpace(table)
		if table == "memory_migrations" { // only has a random number that mem0 gives itself
			continue
		}
		if rows := d.psql("SELECT * FROM mendwire." + table); rows != "" {
			t.Errorf("%s still holds %.500s", table, rows)
		}
	}
}
