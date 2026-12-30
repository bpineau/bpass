package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
)

const (
	goldenDir        = "testdata/golden"
	goldenPassphrase = "bpass-golden-test-passphrase"
	goldenSinglePub  = "age1pq1x66t05cny56m3vvew9573j9tjum45yrjn6egzkupys8y8z6ckpdv3gr289pj5d6rujfgmqs3npvtwhttr72sf8kqx0qt54vkafquw9ycqdjajghaasyruecc0s2ff4v8sk2925t7qsxvhkywkmc2jqa50vuyeywm9vplgz79nkjjznls0kapp2wpgw5r6aj0scqxsdtzt7m2kpqa7z3e0fd3a75s9t7uxuyhj06rn8p0tsec8n4vp608qkl9xnt0yvyu7cgkue62q6vv9a2s2lwjuwkhj4t2aweed5ymvd8qvrrlvtprrfpq57pu4mq909wzccp993y3fwz7vsfk0msqjv7uqqpd5ww8xdfetynkj272gam4x0vzgzwwgv6ds7rscwyyhej0vqqdfdl33fsqgp54v4we4uld339hvvh3nwqg2cy6kwmnp2fsqe7c6hxdpy377k9vmuc350u3339975lums7rfdny4hm33532drx27za9zzpl6x4v7x4vf74fwn9xzkslzyu7ulqvxrfg9uud2vlnq5v3v2mg5fuyha6jyh03pvv9hzvucqanxlqgxzjvy2fpnjkuyxgq2mp2ad9fghqvc4d6s7yyxs7mk22czqqzhwh2sjx08svryzu8xevmdqjnkknfqs50zeqppp9wd6cntun5we62f5d7p2kqsdnrmuuezu48g4fms6r4rnjaasjq30ruwsqhtjuhf9vcqvdp2sj9p5jdt7e5yrp63wvr2gn939knaur4d5fyeecqqkgwc96t2zl8tkd9kh9qzdyzvlfswl223xal5q6vnxrjcc9syxrnzxg8vxkqn7u5049hxk9jcnefslvuuywg4ksf22uurfqx2s92jthwywtrxyzxv22y56qzfcr7g2ydqpg0lezrjts2pp6zwry7wmf0zp02qt9752gr6ajuv6se8px824kzgckt3d9rdw78474dz6yhcuu78jdq4nvf94vx8cr49fmwglxnljtuzrcehn8zr3lsev2w3j286fzqefsz9eqm3zd6fzfsg4c6u7tqzkf45u2vcyqmcf7fvu869crauht46fhhj4uusqc2ya05wva4njvc6h0n5y0exye827lya4ukv0w9fu7254xty093cgl8vgpyc65vqy2cqhfprj0kszhz9e383vce6y2f0eejsxxl0g87rzj9wvvr3hcvwcyw4x0etv877hzv7wecz56z89jxz2lvex74w4pk7ukz2kj3s0d8zr727yxq57rvxkpqknjsjjt7t8f9q4feykmp0f6u83yh4gfj4xg409dmm3fy7c6y8aqy222z9rjytjyf2f2xdra8y5muyu9rspkaypc7xappr3jnwc9y4mm6qujkmwef8ezst7culptggqxuymdqf32hd9v3t6rspjk25tzw9ssjcrqxgx4k2cyss3kype27yeyggv6p7mpfjypu2n6f9d2h5ltfj3mz4p44jdgs22z3fqqpt0rtu4yk8e4927xywxtpjfsty93he95uycddf6kyfay6erf9jqrj9gfanuswxn64pcf4fczny266jy0wfw9m2tzttzakecs8prnsv9xp76kq3w53yf48tsr3kxmqpsdngz7p4mw22t942dstcwa5ddlm4xca6j69tjmvvvu2gs3u222cepv6tamhxf3k5fdzt8qqk4e4qfxtnt4ef3u35jaxhyyysjuglu9ycrc5zdlcejw330nwaz3cm9nw9aggn5kerphegsjvwee60gv5lvtz0zrqyz5rw56eadpdwp4a9dspnprzc8ufn2g2up6wqcyv99yfvlqjp9ckz9hd7c0yuqc8dqr8llkn28yzmtskz3683avf2v7agzl492q48fxu0p2qwv0efmcjxemvuu442cpdnw8fy7pt2hm2xk6hm8e988mv5hr23csz9s272g70"
)

var goldenMultiPubs = []string{
	"age1pq1a2ufa29c8z429wyks3wnddn6tjfht72h8sgnseg7x2l4pp9xpl6mtnuu8fplnyarvv9w3zxts0vjcn6hw6gtk6d0zug2jfr3kct6mxku0ptlwlms89lnggycghmt4yug3twg3szer9u94g3zngqmlynuveuyfde9kzah5aktfucgxvpeqpp0wnfdjduvuaf0dckxw6dxwy53pw59nxuhqxn4rhfps3tjply4rg2gskdujy5mm53vu35jtp6nhxd4m24535t7stpksp2vc87fczmmhvd4h746xup9spuq3xayfj07pyan02kt7esfmcanxxwchgyukxprt547emg3g45ke2ykxkmwygk34x4jy83gp7jff9hmsy8vvvdyrga9dzy2tfh2ypg24nhpct8w436egzayvn0mvag2vqme27zqn979c3ng3pwxk5g8282vhsy0e345rdnevm0tfsjake2e3sf2u4kyrup2swpv0tc5dw3nvpm87s2qwnd2z4lt9rvw8wku8v6pj6ra2u49uplz8e62s6fe2w5nfdgl42y4fvyg4tyqrs97e2t286mgtnmqpj4hdu3z4x0lg5fkd0990rpm52yrcmqlfr08h0zv07qnwnmvvp48h3nf9dw2n2ccexdyzcsuhn42f97ndnm8yqykusz4qcztcgdzw7pzyl8a2df5t7kttfycu2d4cadtfsjnmsrjwem3lkn4g7anxtxfdxnn3du2m3k9xh25c9zqc5v0dnnv4v4c6wqyn7auudz2c65dww6pkcsg0gutk04s3265tdlz0pwzdz8gjprj4qu9twrzzzq6p92sw3rkrvfvj0ucq8q59mc7kj8w9rrc46nr3z25vpy3w69ynf9zj0prf2zrl72yv0t8syx6dnrm2dve3yjug5r68wlfy4x5c8c7epfyu597j6dem5mew8hd2k3sl96wp3zur0rsdwxfv06mvw96n292c59css2mafwjyrt54wxxwz374n996rw8w97f8yeezh48pj40a94khj4pazurf62kzef4qnrgpdeahtvupa7qd87jj3t7a3zvsnr2hp32hsuypxeggz66uq35va3hmwu8jmg9rymyfq6e5grzug3n244k8qr9w6cpn09jhjzd5ac4dl92ks35jth23twkk7s3rau08qqvw2zhcv0wgauhyf2drajlt4vk4zc45hs45rkxlqjqzfghf0pq28k90zjv5cjgdpyd8gcwfnu44pxyhckqvggqh5ggvwmvmra2j9v9xserw64zze08wcf3rx6kn35zzeh0xnj2f957enyquxrmse0jsx52rzetyr9jry3cucwvkt5q4z6jq58mq6tgm7y5q97z7jlhy5qnt83uljezs9mrfmefmcwzjpktvaav8ryqk53tvkugzqc3cu5nyw54gscu439n7c5zjpzgeppz23ynywj3p966ejcuumftdpzsxschw0xqcpkvc74pw42zelm72ngegezpmpgu2amhl8hn2cw0c7qwtd57yy6du6ppmrtmhdnef2hu7d8l8scj0g7ygjwsv47jnqvvcddglvnrufagnnyxtawgnxxu67e4kceaz498gr9gvmvyjfluhge6xccth2vs6e855d64yv03f0rrf7ymeasrgdygzv95yan477nc7vwgpgq24m0t3va8qmh3kg3mceewydpj7nztejyfcpnr66ykw9sj7xf4d7zh0a8fzyqzlpghjkd8njmpfcapc6cdsguvtjytn56cc4vuzkucejh0wypx49fgjfea3gnyalnpdjnux8ls9n95lhxwnw2tgy2rvcvdsnr80gttpar8tyjwyjwrt76hkm448d88welckwj7g53et0qqde4d3r7l0kx0332ha7e0t4gy8etpawzmfs396vclcpce9ykvjmm6kga2pjrmvy7npxur",
	"age1pq1adrvwygeepfcpsnzkkr28k2pjdjxedtkfjx3svv74jyg6srrt8msaaery062ezs5w4ftvugufvykst0kvd0v80rggww2fdjye92fxwr22kjqxg7kq7976pjp3w9ynrz4hxplq25wqnrfrkqxueyf00k8ewjyktzj5ykmucx86x4fgpx52fpxsmytk2ujzeq532p9jcckwvv3sf3jxnpr8ccl2m78es2p3mxkvd0yyeh6xskw88jn07pmenwzxkxe90pc2765nxg60zfrcf6nxawts7f7y49fkq38r4h6rfst3qgnz6ga8gpyf5zu6cssh2g0dgn2zz2crpz54vme0hhmcnvp55ay3fnsx52ea4antmazfpqatdhzax3w9ca9w0fvwz423k3wgupqhpxqn2ccmhuerhegd23mp0ll6u0x7ax9cdgfnyhyc09gn3myuwtlhpkytsf2gge3t806jdzmw26tq2w972u3a09ygmy8yh7xaxwl47ynr2jplldk8w2qvklxf9yu46u6yhy4u9ymen5mkvn4uus8ywynapu803f9vrwvw634648fr7jg0amhyhnzkn5utqnvwjkum3es6xcecf659y9ez20hgrzheq4d2vf4gk89fsqmw6z4qa94ax269et6ryx6dm4xqv4ymnxc3ynstqgr6fceygqwrnmdguhsf0r9atneplctghcfqmpvhysxlfrpsda55dwkxc8jy6hv623506r083emmdcn53cd3gvywy4muwrak23vvu78vvmlnxquvj7r7yyetsarvxjpdhu45dwjvty5xsu0gasmcqtv5d0gwgcl6penz3cspn932prvcw7qedg2fqmtaaydwjyhx59z4etuqrp0ejsfqzf2tfrcszce8mydklrthpet6pvydv9v6dfenkg32cdc5dfdx6cwpnj3ek9kf0pcsqxfvqcwwyptml9t3j85c6hjvagx5kf70dxfl6af2pt88wr7nqy8cakc07ehdx26v00fwg655n9zgcvdsmyc7nu4y6sykfguwcmvw5603gru9ss5p6nhw4jxz5v3kw0w96usnsyzypg4f6fc4s7swc5fnc9qvqamlhmjqe3ztfv6rqywayam0x7t9dx5w76s5n9du5krgxjx99dsyazqxscyzmjjkejqkjwfhva4pqpqtmm5vg38vk00fu9jn7728tjfs8htkzrhyvs7y666d0gkauq9jwysqhnkfpel4pe2k0ckc33zdyudrn2pqpug8ys4r6pjhmu293d5frqw2z6zksrxyzk8h43sxsytdfpdwwsq85jt3n4zyn2fza9hp8k6ucudcqqjwp4qkms2h20aghmprd3tgu6yqqfntwaxnzchcx60ljmhwaezh3zmdh86vxf22hyulzuwm9p00zvg33s4vkgsg8v4fy6v8vsfvkrzq202g7mn2e2jlrxqkgz7wmgv3jhcc2gxk5py4veqz7nx3368fc8njnkahre9w9r39knv24fkacjgwqe6qnuhpftezdrjx86uzz6x3lp2v583sa2eks7t09yxsvry5qsayes4y6srg4r8ztfr3zxpcsmhpnu3p20x6c2cpkcka48nj6fx25z0kxpf8efaf0u2n4p9quw0wdsjqe7gcxu2h29gplc89mj6n27mf3llshrrg7xyvs7tde3wcg6hf3wvyxzt3rvuauyy0xnxv7ha9yg43f900wj9fyjrehklrjmwzy337esaa9d2czes0rax2u0ghvzx79mx0s2vhza49ukmwzcy575082r3r2cy5whm357ayn4xlsvar43tmdqhteuf2c64f0y8xn9lhqteqqtg7nm7refx8pr5zxvxhr09pfcymct3zge7vqwjvnxum3lr30fc74ycfpz8q35t5nkkw42d5575tsa8v8g5e7s3y5sj8v0s8v8tfkar",
}

var goldenFixtureSHA256 = map[string]string{
	"identities-bpass-wf19.age":        "b77d5491cdef74fc5c9d04acee00330b7ec4fdaa959d38fdf13845e23c1342a1",
	"identities-gopass-wf18.age":       "c0d0f44e21a3d9f598c7c1c5d5f004f6c9d47a0f10ae5b97f4ddd840929c03be",
	"identities-multi-wf19.age":        "5fc331cc9b5f05161f27d530551c834acbd1128a5dfdb46a644a603cf8f0f859",
	"store-multi/.age-recipients":      "9acf2cefd1228f4cd42152b1dcdc00063b0e2d8fb38adec08b866d08f899ac8b",
	"store-multi/.gitattributes":       "c14e43e7962aff5972b6b2eb266ed2cafecc8a05a36abf35af8a0129d0cd072b",
	"store-multi/multi-a.age":          "57ffd05cee7b13ecd1e081cdc1625044d228dfb3440dae340741ddddc63af46c",
	"store-multi/nested/multi-b.age":   "20d9987504e0da6b1cc985b6a7b9d9ab187ff684a3eeef132cd6aabf1a68ff3f",
	"store/.age-recipients":            "4b3c321c811a92957e1ba194f9e989ebc7383dab868a658ca89659a8d3797ee7",
	"store/.gitattributes":             "c14e43e7962aff5972b6b2eb266ed2cafecc8a05a36abf35af8a0129d0cd072b",
	"store/binary-bytes.age":           "00d851383bc3d7be6001f0319278960040e6c953c347896359b0bf0c2186c8ad",
	"store/crlf-and-unicode.age":       "4a3d921794f0fbbd74fb3049ffb03ffdb7d7522206eb8219e5d0c23dad34cbd3",
	"store/crlf-ciphertext.age":        "9d78cf6b75d35e06e00e599e43305a6cfc3941c6f5c43af54e6eba73bfe77dd2",
	"store/empty.age":                  "7ff6effdf7e5f405fa3e123d1522dd070e4db89553ea41c5def0085545f3bb76",
	"store/nested/deep/multichunk.age": "5ad764967685c71d9377c7c91b90bc2cf6fad72897078bb553320014c374f1bc",
	"store/no-newline.age":             "b6b345031406ed04d1d973c37d70a59a6b0283565bca1bf25b51c299fb6271fc",
	"store/simple.age":                 "35026ad837febf35ce5f807eb7de906d0456038fee9232689501bb6724d52db2",
}

type cachedGoldenIdentity struct {
	once   sync.Once
	ids    []*age.HybridIdentity
	fastCT []byte
	err    error
}

var (
	goldenSingleCache cachedGoldenIdentity
	goldenMultiCache  cachedGoldenIdentity
)

func loadCachedGoldenIdentity(t *testing.T, cache *cachedGoldenIdentity, frozenIDRel string, wantPubs []string) ([]*age.HybridIdentity, []byte) {
	t.Helper()
	cache.once.Do(func() {
		ct, err := os.ReadFile(filepath.Join(goldenDir, frozenIDRel))
		if err != nil {
			cache.err = err
			return
		}
		pt, err := decryptIdentityBytes(ct, []byte(goldenPassphrase))
		if err != nil {
			cache.err = fmt.Errorf("decryptIdentityBytes(%s): %w", frozenIDRel, err)
			return
		}
		defer clear(pt)

		ids, err := parsePQIdentities(pt)
		if err != nil {
			cache.err = fmt.Errorf("parsePQIdentities(%s): %w", frozenIDRel, err)
			return
		}
		gotPubs := make([]string, len(ids))
		for i, id := range ids {
			gotPubs[i] = id.Recipient().String()
		}
		slices.Sort(gotPubs)
		wantSorted := slices.Clone(wantPubs)
		slices.Sort(wantSorted)
		if !slices.Equal(gotPubs, wantSorted) {
			cache.err = fmt.Errorf("%s public keys mismatch: got %d keys, want %d keys", frozenIDRel, len(gotPubs), len(wantSorted))
			return
		}
		fastCT, err := encryptIdentity(ids, []byte(goldenPassphrase), 10)
		if err != nil {
			cache.err = err
			return
		}
		cache.ids = ids
		cache.fastCT = fastCT
	})
	if cache.err != nil {
		t.Fatal(cache.err)
	}
	return cache.ids, cache.fastCT
}

func goldenMultichunkPayload(n int) []byte {
	var buf bytes.Buffer
	for i := 0; buf.Len() < n; i++ {
		_, _ = fmt.Fprintf(&buf, "chunk-line-%05d: abcdefghijklmnopqrstuvwxyz0123456789\n", i)
	}
	return buf.Bytes()[:n]
}

func goldenBinaryPayload() []byte {
	b := make([]byte, 256)
	for i := range 256 {
		b[i] = byte(i)
	}
	return b
}

func goldenSinglePlaintexts() map[string][]byte {
	return map[string][]byte{
		"binary-bytes":           goldenBinaryPayload(),
		"crlf-and-unicode":       []byte("line1-crlf\r\nline2-lf\naccent: caf\u00e9\ncjk: \u6d4b\u8bd5\r\n"),
		"crlf-ciphertext":        []byte("golden-crlf-ciphertext-payload\n"),
		"empty":                  {},
		"nested/deep/multichunk": goldenMultichunkPayload(65537),
		"no-newline":             []byte("golden-no-trailing-newline"),
		"simple":                 []byte("golden-simple-line-1\ngolden-simple-line-2\n"),
	}
}

func goldenMultiPlaintexts() map[string][]byte {
	return map[string][]byte{
		"multi-a":        []byte("golden-multi-key-alpha\n"),
		"nested/multi-b": []byte("golden-multi-key-beta\r\nline2"),
	}
}

func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func copyGoldenStoreTree(t *testing.T, srcStoreRel, dstStoreDir string) {
	t.Helper()
	srcStore := filepath.Join(goldenDir, srcStoreRel)
	if err := filepath.WalkDir(srcStore, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(srcStore, path)
		if relErr != nil || rel == "." {
			return relErr
		}
		dst := filepath.Join(dstStoreDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		return os.WriteFile(dst, data, 0o600)
	}); err != nil {
		t.Fatal(err)
	}

	if err := gitInit(dstStoreDir); err != nil {
		t.Fatal(err)
	}
	if _, stderr, cfgErr := gitRun(dstStoreDir, "config", "user.name", "Golden Test"); cfgErr != nil {
		t.Fatalf("git config user.name: %v (%s)", cfgErr, stderr)
	}
	if _, stderr, cfgErr := gitRun(dstStoreDir, "config", "user.email", "golden@example.invalid"); cfgErr != nil {
		t.Fatalf("git config user.email: %v (%s)", cfgErr, stderr)
	}
	if _, stderr, addErr := gitRun(dstStoreDir, "add", "--all"); addErr != nil {
		t.Fatalf("git add: %v (%s)", addErr, stderr)
	}
	if _, stderr, commitErr := gitRun(dstStoreDir, "commit", "-q", "-m", "Import frozen golden fixtures"); commitErr != nil {
		t.Fatalf("git commit: %v (%s)", commitErr, stderr)
	}
}

func copyGoldenEnv(t *testing.T, srcStoreRel, srcIDRel string) *testEnv {
	t.Helper()
	home := t.TempDir()
	storeDir := filepath.Join(home, "store")
	idFile := filepath.Join(home, "identities")
	tmpDir := filepath.Join(home, "tmp")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}

	idBytes, err := os.ReadFile(filepath.Join(goldenDir, srcIDRel))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(idFile, idBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	copyGoldenStoreTree(t, srcStoreRel, storeDir)

	return &testEnv{
		t:        t,
		storeDir: storeDir,
		idFile:   idFile,
		tmpDir:   tmpDir,
		pass:     goldenPassphrase,
		env: map[string]string{
			"HOME":                home,
			"BPASS_STORE_DIR":     storeDir,
			"BPASS_IDENTITY_FILE": idFile,
			"BPASS_TMPDIR":        tmpDir,
		},
	}
}

func setEditorCopyFromFile(t *testing.T, te *testEnv, data []byte) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "edit-payload.bin")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	te.setEditorScript(fmt.Sprintf(`cp %q "$1"`, src))
}

func setEditorVerifyThenCopy(t *testing.T, te *testEnv, wantBefore, next []byte) {
	t.Helper()
	dir := t.TempDir()
	beforeFile := filepath.Join(dir, "want-before.bin")
	afterFile := filepath.Join(dir, "write-after.bin")
	if err := os.WriteFile(beforeFile, wantBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(afterFile, next, 0o600); err != nil {
		t.Fatal(err)
	}
	te.setEditorScript(fmt.Sprintf("cmp -s %q \"$1\" || exit 42\ncp %q \"$1\"\n", beforeFile, afterFile))
}

func assertBlobAndShow(t *testing.T, te *testEnv, ids []*age.HybridIdentity, name string, want []byte) {
	t.Helper()
	got, _ := te.mustRun("show", name)
	if !bytes.Equal([]byte(got), want) {
		t.Fatalf("bpass show %s: len=%d want=%d", name, len(got), len(want))
	}
	rel := name + ".age"
	diskBytes, err := os.ReadFile(filepath.Join(te.storeDir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	blobCmd := exec.Command("git", "-C", te.storeDir, "cat-file", "blob", "HEAD:./"+rel)
	blobCmd.Env = gitEnv()
	blob, err := blobCmd.Output()
	if err != nil {
		t.Fatalf("git cat-file HEAD:./%s: %v", rel, err)
	}
	if !bytes.Equal(blob, diskBytes) {
		t.Fatalf("HEAD blob %s differs from working tree (%d vs %d bytes)", rel, len(blob), len(diskBytes))
	}
	pt, err := decryptSecret(blob, ids)
	if err != nil || !bytes.Equal(pt, want) {
		t.Fatalf("HEAD blob %s failed decrypt check: len=%d want=%d err=%v", rel, len(pt), len(want), err)
	}
	if st, stErr := gitStatusPorcelain(te.storeDir); stErr != nil || st != "" {
		t.Fatalf("expected clean git status after %s, got (%q, %v)", name, st, stErr)
	}
}

func TestGoldenFixturesIntegrity(t *testing.T) {
	t.Parallel()
	seen := make(map[string]bool, len(goldenFixtureSHA256))
	err := filepath.WalkDir(goldenDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		rel, relErr := filepath.Rel(goldenDir, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if rel == "README.md" {
			return nil
		}
		wantSum, ok := goldenFixtureSHA256[rel]
		if !ok {
			t.Errorf("unexpected file in %s: %s", goldenDir, rel)
			return nil
		}
		seen[rel] = true
		if gotSum := sha256HexFile(t, path); gotSum != wantSum {
			t.Errorf("golden fixture %s SHA-256 = %s, want %s (possible checkout EOL corruption or accidental overwrite)", rel, gotSum, wantSum)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for rel := range goldenFixtureSHA256 {
		if !seen[rel] {
			t.Errorf("missing expected golden fixture: %s/%s", goldenDir, rel)
		}
	}

	crlfCT, err := os.ReadFile(filepath.Join(goldenDir, "store", "crlf-ciphertext.age"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(crlfCT, []byte("\r\n")) {
		t.Fatal("crlf-ciphertext.age lost its CRLF bytes (check .gitattributes)")
	}
	if bytes.ContainsRune(crlfCT, 0) {
		t.Fatal("crlf-ciphertext.age unexpectedly contains a NUL byte")
	}
}

func TestGoldenFrozenIdentitiesCLI(t *testing.T) {
	t.Parallel()

	// Each subtest exercises an unmodified frozen identity file (scrypt wf=19 / wf=18 / multi-key)
	// directly through the real CLI show/edit paths in parallel (~2-3s wall-clock under make test).
	t.Run("bpass_wf19", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store", "identities-bpass-wf19.age")
		expected := goldenSinglePlaintexts()

		lsOut, _ := te.mustRun("ls")
		wantNames := []string{
			"binary-bytes",
			"crlf-and-unicode",
			"crlf-ciphertext",
			"empty",
			"nested/deep/multichunk",
			"no-newline",
			"simple",
		}
		if lsOut != strings.Join(wantNames, "\n")+"\n" {
			t.Fatalf("bpass ls = %q, want %q", lsOut, strings.Join(wantNames, "\n")+"\n")
		}

		// Edit directly with the unmodified frozen wf=19 identity: editor verifies it received
		// exact gopass-created simple.age plaintext before writing the updated bytes.
		updated := []byte("wf19-updated-line-1\nwf19-updated-line-2\n")
		setEditorVerifyThenCopy(t, te, expected["simple"], updated)
		te.mustRun("edit", "simple")

		ids, _ := loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		savedCT, err := os.ReadFile(filepath.Join(te.storeDir, "simple.age"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := decryptSecret(savedCT, ids)
		if err != nil || !bytes.Equal(pt, updated) {
			t.Fatalf("post-edit simple.age decrypt = (%q, %v), want %q", string(pt), err, string(updated))
		}
	})

	t.Run("gopass_wf18", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store", "identities-gopass-wf18.age")
		expected := goldenSinglePlaintexts()

		// Verify frozen age-v1.4.0-created crlf-and-unicode.age decrypts via real gopass wf=18 CLI show.
		if got, _ := te.mustRun("show", "crlf-and-unicode"); got != string(expected["crlf-and-unicode"]) {
			t.Fatalf("show crlf-and-unicode = %q, want %q", got, string(expected["crlf-and-unicode"]))
		}

		// Edit directly with the unmodified frozen gopass wf=18 identity.
		updated := []byte("edited-with-gopass-wf18-identity")
		setEditorVerifyThenCopy(t, te, expected["no-newline"], updated)
		te.mustRun("edit", "no-newline")

		ids, _ := loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		savedCT, err := os.ReadFile(filepath.Join(te.storeDir, "no-newline.age"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := decryptSecret(savedCT, ids)
		if err != nil || !bytes.Equal(pt, updated) {
			t.Fatalf("post-edit no-newline.age decrypt = (%q, %v), want %q", string(pt), err, string(updated))
		}
	})

	t.Run("multi_key_wf19", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store-multi", "identities-multi-wf19.age")
		expected := goldenMultiPlaintexts()

		// Edit directly with the unmodified frozen 2-key PQ identity (editor verifies pre-edit plaintext).
		updated := []byte("multi-key-updated-secret\r\n")
		setEditorVerifyThenCopy(t, te, expected["multi-a"], updated)
		te.mustRun("edit", "multi-a")

		// Verify untouched sibling is byte-for-byte identical to frozen fixture.
		siblingPath := filepath.Join(te.storeDir, "nested", "multi-b.age")
		if gotSum := sha256HexFile(t, siblingPath); gotSum != goldenFixtureSHA256["store-multi/nested/multi-b.age"] {
			t.Fatalf("untouched sibling multi-b.age changed: got %s, want %s", gotSum, goldenFixtureSHA256["store-multi/nested/multi-b.age"])
		}

		// Verify both edited multi-a.age and frozen age-v1.4.0 nested/multi-b.age decrypt with
		// EACH of the 2 PQ identities individually.
		ids, _ := loadCachedGoldenIdentity(t, &goldenMultiCache, "identities-multi-wf19.age", goldenMultiPubs)
		if len(ids) != 2 {
			t.Fatalf("expected 2 PQ identities, got %d", len(ids))
		}
		for rel, want := range map[string][]byte{
			"multi-a.age":        updated,
			"nested/multi-b.age": expected["nested/multi-b"],
		} {
			ct, err := os.ReadFile(filepath.Join(te.storeDir, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			for i, id := range ids {
				pt, decErr := decryptSecret(ct, []*age.HybridIdentity{id})
				if decErr != nil || !bytes.Equal(pt, want) {
					t.Fatalf("%s failed decrypt with identity #%d: pt=%q err=%v", rel, i+1, string(pt), decErr)
				}
			}
		}
	})
}

func TestGoldenEditMvRmAndNonCorruption(t *testing.T) {
	t.Parallel()

	// 1. Full read + edit matrix across all frozen edge cases and 64 KiB STREAM chunk boundaries.
	t.Run("read_and_edit_matrix", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store", "identities-bpass-wf19.age")
		ids, fastCT := loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		if err := os.WriteFile(te.idFile, fastCT, 0o600); err != nil {
			t.Fatal(err)
		}

		current := goldenSinglePlaintexts()
		for name, want := range current {
			assertBlobAndShow(t, te, ids, name, want)
		}

		reversedBin := make([]byte, 256)
		for i := range 256 {
			reversedBin[i] = byte(255 - i)
		}

		editSteps := []struct {
			name string
			next []byte
		}{
			{"simple", []byte("simple-edited-1\nsimple-edited-2\n")},
			{"empty", []byte("formerly-empty-secret\n")},
			{"no-newline", []byte{}}, // exact non-empty -> 0-byte empty edit
			{"crlf-and-unicode", []byte("updated-crlf\r\naccent: \u00e9\u00e0\u00fc\nno-end-lf")},
			{"binary-bytes", reversedBin},
			{"nested/deep/multichunk", goldenMultichunkPayload(65535)},
			{"nested/deep/multichunk", goldenMultichunkPayload(65536)},
			{"nested/deep/multichunk", goldenMultichunkPayload(65660)},
		}

		for _, step := range editSteps {
			beforeHashes := make(map[string]string, len(current))
			for sibling := range current {
				if sibling == step.name {
					continue
				}
				beforeHashes[sibling] = sha256HexFile(t, filepath.Join(te.storeDir, filepath.FromSlash(sibling+".age")))
			}

			setEditorCopyFromFile(t, te, step.next)
			te.mustRun("edit", step.name)
			current[step.name] = step.next

			assertBlobAndShow(t, te, ids, step.name, step.next)

			// Verify every untouched sibling remained byte-for-byte identical on disk and decryptable.
			for sibling, wantHash := range beforeHashes {
				gotHash := sha256HexFile(t, filepath.Join(te.storeDir, filepath.FromSlash(sibling+".age")))
				if gotHash != wantHash {
					t.Fatalf("editing %s modified untouched sibling %s (%s -> %s)", step.name, sibling, wantHash, gotHash)
				}
				got, _ := te.mustRun("show", sibling)
				if !bytes.Equal([]byte(got), current[sibling]) {
					t.Fatalf("sibling %s plaintext changed after editing %s", sibling, step.name)
				}
			}
		}
	})

	// 2. Failed/aborted edits, mv, and rm on frozen fixtures preserve exact bytes of untouched files.
	t.Run("failed_edits_mv_and_rm", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store", "identities-bpass-wf19.age")
		_, fastCT := loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		if err := os.WriteFile(te.idFile, fastCT, 0o600); err != nil {
			t.Fatal(err)
		}

		simplePath := filepath.Join(te.storeDir, "simple.age")
		origSimpleHash := goldenFixtureSHA256["store/simple.age"]

		// (a) Deliberate abort (:cq / exit 1).
		te.setEditorScript(`printf 'discarded-abort\n' > "$1"; exit 1`)
		if code, _, _ := te.run("edit", "simple"); code == 0 {
			t.Fatal("expected nonzero exit on :cq abort")
		}
		if got := sha256HexFile(t, simplePath); got != origSimpleHash {
			t.Fatalf("simple.age modified after :cq abort: %s != %s", got, origSimpleHash)
		}

		// (b) Concurrent modification during edit must not clobber the concurrent writer.
		origSimpleBytes, err := os.ReadFile(simplePath)
		if err != nil {
			t.Fatal(err)
		}
		te.setEditorScript(fmt.Sprintf("printf 'concurrent-edit\\n' > \"$1\"\nprintf 'x' >> %q\n", simplePath))
		code, _, stderr := te.run("edit", "simple")
		if code == 0 || !strings.Contains(stderr, "concurrent modification") {
			t.Fatalf("expected concurrent modification error: code=%d stderr=%q", code, stderr)
		}
		for line := range strings.SplitSeq(stderr, "\n") {
			if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
				_ = os.RemoveAll(filepath.Dir(strings.TrimSpace(after)))
			}
		}
		afterConcurrent, err := os.ReadFile(simplePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterConcurrent, append(slices.Clone(origSimpleBytes), 'x')) {
			t.Fatal("bpass clobbered concurrent modification on simple.age")
		}
		if _, _, err = gitRun(te.storeDir, "checkout", "--", "simple.age"); err != nil {
			t.Fatal(err)
		}
		if got := sha256HexFile(t, simplePath); got != origSimpleHash {
			t.Fatalf("simple.age not restored to exact fixture bytes: %s != %s", got, origSimpleHash)
		}

		// (c) Injected defective encryption leaves frozen simple.age byte-identical.
		wrongKey, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		te.setEditorScript(`printf 'broken-encrypt-edit\n' > "$1"`)
		var outBuf, errBuf bytes.Buffer
		a := &app{
			stdin:      strings.NewReader(""),
			stdout:     &outBuf,
			stderr:     &errBuf,
			getenv:     mapGetenv(te.env),
			isTerminal: func() bool { return true },
			prompter:   func(string) ([]byte, error) { return []byte(te.pass), nil },
			scryptWork: 10,
			encryptFn: func(pt []byte, _ []*age.HybridRecipient) ([]byte, error) {
				return encryptSecret(pt, []*age.HybridRecipient{wrongKey.Recipient()})
			},
		}
		if failCode := a.run([]string{"edit", "simple"}); failCode == 0 {
			t.Fatal("expected edit to fail on defective encryptFn")
		}
		for line := range strings.SplitSeq(errBuf.String(), "\n") {
			if _, after, ok := strings.Cut(line, "preserved for recovery at: "); ok {
				_ = os.RemoveAll(filepath.Dir(strings.TrimSpace(after)))
			}
		}
		if got := sha256HexFile(t, simplePath); got != origSimpleHash {
			t.Fatalf("simple.age modified despite failed encryption: %s != %s", got, origSimpleHash)
		}

		// (d) Move preserves exact frozen ciphertext bytes and decryptability.
		te.mustRun("mv", "crlf-and-unicode", "moved/crlf-and-unicode")
		movedPath := filepath.Join(te.storeDir, "moved", "crlf-and-unicode.age")
		if got := sha256HexFile(t, movedPath); got != goldenFixtureSHA256["store/crlf-and-unicode.age"] {
			t.Fatalf("mv altered ciphertext bytes: %s != %s", got, goldenFixtureSHA256["store/crlf-and-unicode.age"])
		}
		expected := goldenSinglePlaintexts()
		if got, _ := te.mustRun("show", "moved/crlf-and-unicode"); got != string(expected["crlf-and-unicode"]) {
			t.Fatalf("moved secret plaintext mismatch: %q", got)
		}

		// (e) Remove deletes only target; remaining frozen files remain byte-identical.
		te.mustRun("rm", "no-newline")
		if _, statErr := os.Stat(filepath.Join(te.storeDir, "no-newline.age")); !os.IsNotExist(statErr) {
			t.Fatalf("no-newline.age should be removed, stat err=%v", statErr)
		}
		for _, kept := range []string{"simple", "empty", "binary-bytes", "crlf-ciphertext", "nested/deep/multichunk"} {
			if got := sha256HexFile(t, filepath.Join(te.storeDir, filepath.FromSlash(kept+".age"))); got != goldenFixtureSHA256["store/"+kept+".age"] {
				t.Fatalf("rm altered sibling %s", kept)
			}
		}
	})

	// 3. Exercise crlf-ciphertext.age and edits under core.autocrlf=true + clone.
	t.Run("autocrlf_true_edit_and_clone", func(t *testing.T) {
		t.Parallel()
		te := copyGoldenEnv(t, "store", "identities-bpass-wf19.age")
		ids, fastCT := loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		if err := os.WriteFile(te.idFile, fastCT, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, stderr, err := gitRun(te.storeDir, "config", "core.autocrlf", "true"); err != nil {
			t.Fatalf("git config core.autocrlf: %v (%s)", err, stderr)
		}
		if _, stderr, err := gitRun(te.storeDir, "config", "core.attributesFile", "/dev/null"); err != nil {
			t.Fatalf("git config core.attributesFile: %v (%s)", err, stderr)
		}

		expected := goldenSinglePlaintexts()
		updatedSimple := []byte("autocrlf-edited-simple\r\nline2\n")
		setEditorCopyFromFile(t, te, updatedSimple)
		te.mustRun("edit", "simple")
		expected["simple"] = updatedSimple

		// crlf-ciphertext.age must stay byte-identical and decryptable in HEAD and working copy.
		if got := sha256HexFile(t, filepath.Join(te.storeDir, "crlf-ciphertext.age")); got != goldenFixtureSHA256["store/crlf-ciphertext.age"] {
			t.Fatalf("crlf-ciphertext.age changed under core.autocrlf=true")
		}
		assertBlobAndShow(t, te, ids, "crlf-ciphertext", expected["crlf-ciphertext"])

		// Clone with core.autocrlf=true and verify every secret in the clone matches HEAD and decrypts.
		cloneDir := filepath.Join(t.TempDir(), "clone")
		cloneCmd := exec.Command("git", "-c", "core.autocrlf=true", "-c", "core.attributesFile=/dev/null", "clone", "--template=", te.storeDir, cloneDir)
		cloneCmd.Env = gitEnv()
		if out, err := cloneCmd.CombinedOutput(); err != nil {
			t.Fatalf("git clone failed: %v\n%s", err, string(out))
		}
		if _, stderr, err := gitRun(cloneDir, "config", "core.autocrlf", "true"); err != nil {
			t.Fatalf("git config clone core.autocrlf: %v (%s)", err, stderr)
		}
		if _, stderr, err := gitRun(cloneDir, "config", "core.attributesFile", "/dev/null"); err != nil {
			t.Fatalf("git config clone core.attributesFile: %v (%s)", err, stderr)
		}
		teClone := *te
		teClone.storeDir = cloneDir
		teClone.env = map[string]string{
			"HOME":                te.env["HOME"],
			"BPASS_STORE_DIR":     cloneDir,
			"BPASS_IDENTITY_FILE": te.idFile,
			"BPASS_TMPDIR":        te.tmpDir,
		}
		for name, want := range expected {
			assertBlobAndShow(t, &teClone, ids, name, want)
		}
		if got := sha256HexFile(t, filepath.Join(cloneDir, "crlf-ciphertext.age")); got != goldenFixtureSHA256["store/crlf-ciphertext.age"] {
			t.Fatalf("cloned crlf-ciphertext.age altered under core.autocrlf=true")
		}
	})
}

func TestGoldenCrossToolInterop(t *testing.T) {
	strictCI := os.Getenv("CI") != ""

	setupEditedStore := func(t *testing.T) (home, storeDir string, ids []*age.HybridIdentity, expected map[string][]byte) {
		t.Helper()
		home = t.TempDir()
		storeDir = filepath.Join(home, ".local", "share", "gopass", "stores", "root")
		gpIDFile := filepath.Join(home, ".config", "gopass", "age", "identities")
		fastIDFile := filepath.Join(home, "fast-identities")
		tmpDir := filepath.Join(home, "tmp")
		for _, d := range []string{storeDir, filepath.Dir(gpIDFile), tmpDir} {
			if mkErr := os.MkdirAll(d, 0o700); mkErr != nil {
				t.Fatal(mkErr)
			}
		}

		gpIDBytes, readErr := os.ReadFile(filepath.Join(goldenDir, "identities-gopass-wf18.age"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if wrErr := os.WriteFile(gpIDFile, gpIDBytes, 0o600); wrErr != nil {
			t.Fatal(wrErr)
		}
		var fastCT []byte
		ids, fastCT = loadCachedGoldenIdentity(t, &goldenSingleCache, "identities-gopass-wf18.age", []string{goldenSinglePub})
		if wrErr := os.WriteFile(fastIDFile, fastCT, 0o600); wrErr != nil {
			t.Fatal(wrErr)
		}

		copyGoldenStoreTree(t, "store", storeDir)

		gpCfg := "[mounts]\n\tpath = " + storeDir + "\n"
		if wrErr := os.WriteFile(filepath.Join(home, ".config", "gopass", "config"), []byte(gpCfg), 0o600); wrErr != nil {
			t.Fatal(wrErr)
		}

		te := &testEnv{
			t:        t,
			storeDir: storeDir,
			idFile:   fastIDFile,
			tmpDir:   tmpDir,
			pass:     goldenPassphrase,
			env: map[string]string{
				"HOME":                home,
				"BPASS_STORE_DIR":     storeDir,
				"BPASS_IDENTITY_FILE": fastIDFile,
				"BPASS_TMPDIR":        tmpDir,
			},
		}

		expected = goldenSinglePlaintexts()
		reversedBin := make([]byte, 256)
		for i := range 256 {
			reversedBin[i] = byte(255 - i)
		}
		edits := []struct {
			name string
			val  []byte
		}{
			{"simple", []byte("interop-post-edit-simple\n")},
			{"crlf-and-unicode", []byte("interop-crlf\r\ncaf\u00e9-\u6d4b\u8bd5\n")},
			{"empty", []byte("interop-now-non-empty\n")},
			{"no-newline", []byte{}},
			{"binary-bytes", reversedBin},
			{"nested/deep/multichunk", goldenMultichunkPayload(65587)},
		}
		for _, ed := range edits {
			setEditorCopyFromFile(t, te, ed.val)
			te.mustRun("edit", ed.name)
			expected[ed.name] = ed.val
		}
		return home, storeDir, ids, expected
	}

	t.Run("age_v140", func(t *testing.T) {
		ageBin := findTestBin("BPASS_TEST_AGE_BIN", "age")
		if ageBin == "" {
			if strictCI || os.Getenv("BPASS_TEST_AGE_BIN") != "" {
				t.Fatal("age v1.4.x binary required in CI or when BPASS_TEST_AGE_BIN is set")
			}
			t.Skip("age binary not available (set BPASS_TEST_AGE_BIN or install age v1.4.0 in PATH)")
		}
		verOut, err := exec.Command(ageBin, "--version").CombinedOutput()
		if err != nil || !strings.HasPrefix(strings.TrimSpace(string(verOut)), "v1.4.") {
			if strictCI || os.Getenv("BPASS_TEST_AGE_BIN") != "" {
				t.Fatalf("age binary %s is not v1.4.x (%q)", ageBin, strings.TrimSpace(string(verOut)))
			}
			t.Skipf("age binary %s is not v1.4.x (%q)", ageBin, strings.TrimSpace(string(verOut)))
		}

		_, storeDir, ids, expected := setupEditedStore(t)
		plainID := filepath.Join(t.TempDir(), "plain.key")
		if err = os.WriteFile(plainID, []byte(ids[0].String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, want := range expected {
			secretFile := filepath.Join(storeDir, filepath.FromSlash(name+".age"))
			out, decErr := exec.Command(ageBin, "-d", "-i", plainID, secretFile).Output()
			if decErr != nil {
				t.Fatalf("age -d failed on post-edit %s: %v", name, decErr)
			}
			if !bytes.Equal(out, want) {
				t.Fatalf("age -d mismatch on %s: len=%d want=%d", name, len(out), len(want))
			}
		}
	})

	t.Run("gopass", func(t *testing.T) {
		gopassBin := findTestBin("BPASS_TEST_GOPASS_BIN", "gopass")
		if gopassBin == "" {
			if strictCI || os.Getenv("BPASS_TEST_GOPASS_BIN") != "" {
				t.Fatal("gopass binary required in CI or when BPASS_TEST_GOPASS_BIN is set")
			}
			t.Skip("gopass binary not available (set BPASS_TEST_GOPASS_BIN or install gopass in PATH)")
		}

		home, _, _, expected := setupEditedStore(t)
		runGopass := func(args ...string) string {
			t.Helper()
			cmd := exec.Command(gopassBin, args...)
			cmd.Env = append(stripEnv(os.Environ(), "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "GOPASS_CONFIG", "PASSWORD_STORE_DIR", "AGEDEBUG"),
				"HOME="+home,
				"GOPASS_HOMEDIR="+home,
				"GOPASS_AGE_PASSWORD="+goldenPassphrase,
				"GOPASS_NO_NOTIFY=true",
			)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			if runErr := cmd.Run(); runErr != nil {
				t.Fatalf("gopass %v failed: %v\nstdout: %s\nstderr: %s", args, runErr, outBuf.String(), errBuf.String())
			}
			return outBuf.String()
		}

		for _, name := range []string{"simple", "empty", "crlf-ciphertext"} {
			got := runGopass("show", "-o", name)
			if strings.TrimRight(got, "\n") != strings.TrimRight(string(expected[name]), "\n") {
				t.Fatalf("gopass show -o %s = %q, want %q", name, got, string(expected[name]))
			}
		}
	})
}
