package redact

import (
	"strings"
	"testing"
)

// TestText checks messages with █ in place of every sensitive value.
func TestText(t *testing.T) {
	for text, want := range map[string]string{
		// Keys and values
		`login password=geheim! from 192.0.2.1`:                   `login password=█ from 192.0.2.1`,
		`password="two words" ok`:                                 `password="█" ok`,
		`password=a,b;c rest`:                                     `password=█ rest`,
		`Server=db;Uid=x;Pwd=s3cr3t`:                              `Server=db;Uid=x;Pwd=█`,
		`db_password: s3cr3t`:                                     `db_password: █`,
		`{"username":"alice","password":"a\"b","port":22}`:        `{"username":"█","password":"█","port":22}`,
		`body={\"user\":\"alice\",\"token\":\"abc\",\"port\":22}`: `body={\"user\":\"█\",\"token\":\"█\",\"port\":22}`,
		`GET /login?user=bob&password=x1&lang=de HTTP/1.1`:        `GET /login?user=█&password=█&lang=de HTTP/1.1`,
		`mysql --password geheim --host db`:                       `mysql --password █ --host db`,
		`snmp community: public`:                                  `snmp community: █`,
		`srcip=192.0.2.1 user="alice" srcuser=bob, action="pass"`: `srcip=192.0.2.1 user="█" srcuser=█, action="pass"`,
		`password='cut off at the en`:                             `password='█`,
		"Account Name:\t\talice Account Domain: CORP":             "Account Name:\t\t█ Account Domain: CORP",
		`SubjectUserName: alice`:                                  `SubjectUserName: █`,
		`Authorization: Basic YWxpY2U6eA==`:                       `Authorization: █`,
		`"Cookie": "sid=1; b=2" end`:                              `"Cookie": "█" end`,
		`token is Bearer abcdefghijklmnop`:                        `token is Bearer █`,
		`clone https://bob:pw@git.example.com/x`:                  `clone https://█:█@git.example.com/x`,
		`got eyJhbGciOi.eyJzdWIi.c2ln now`:                        `got █ now`,
		// Phrases
		`Accepted publickey for alice from 192.0.2.7 port 50122 ssh2`:    `Accepted publickey for █ from 192.0.2.7 port 50122 ssh2`,
		`Failed password for invalid user bob from 192.0.2.7 port 1`:     `Failed password for invalid user █ from 192.0.2.7 port 1`,
		`Invalid user  from 192.0.2.7 port 1`:                            `Invalid user  from 192.0.2.7 port 1`,
		`Disconnected from user alice 192.0.2.7 port 1`:                  `Disconnected from user █ 192.0.2.7 port 1`,
		`User alice from 192.0.2.7 not allowed`:                          `User █ from 192.0.2.7 not allowed`,
		`session opened for user root(uid=0) by alice(uid=1000)`:         `session opened for user █(uid=0) by █(uid=1000)`,
		`New session 5 of user alice.`:                                   `New session 5 of user █.`,
		`alice : TTY=ttyp0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin`: `█ : TTY=ttyp0 ; PWD=/home/█ ; USER=█ ; COMMAND=/bin`,
		`alice ran command rcctl restart httpd as root from /home/alice`: `█ ran command rcctl restart httpd as █ from /home/█`,
		`command not permitted for bob: ls`:                              `command not permitted for █: ls`,
		`alice to root on /dev/ttyp0`:                                    `█ to █ on /dev/ttyp0`,
		`open C:\Users\alice\file.txt`:                                   `open C:\Users\█\file.txt`,
		`to=<alice@example.com>, status=sent`:                            `to=<█>, status=sent`,
		// Numbers
		`paid with 4111 1111 1111 1111 ok`:  `paid with █ ok`,
		`IBAN DE89 3704 0044 0532 0130 00.`: `IBAN █.`,
	} {
		if got := Text(text); got != strings.ReplaceAll(want, "█", Mask) {
			t.Errorf("%s\n got %s", text, got)
		}
	}
}

// TestHarmless checks messages that stay as they are.
func TestHarmless(t *testing.T) {
	for _, text := range []string{
		`Server listening on 0.0.0.0 port 22.`,
		`Received disconnect from 192.0.2.7 port 50122:11: disconnected by user`,
		`user authentication failed`,
		`for user authentication see the manual`,
		`loghost "@tcp://192.0.2.1:6514" connection close`,
		`action=pass bypass=1 order 4111111111111112 time 1765620000250`,
		`tcp_input: segment 2001:db8::1 to 192.0.2.1:443 dropped`,
		``,
	} {
		if got := Text(text); got != text {
			t.Errorf("%s\n got %s", text, got)
		}
	}
}

func BenchmarkText(b *testing.B) {
	text := strings.Repeat(`Accepted publickey for alice from 192.0.2.7 port 50122 ssh2 `, 35)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		Text(text)
	}
}
