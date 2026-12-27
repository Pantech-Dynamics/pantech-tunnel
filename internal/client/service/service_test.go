package service

import (
	"strings"
	"testing"
)

func spec() Spec {
	return Spec{Name: "myapp", Executable: "/usr/local/bin/pantech-tunnel", Args: []string{"http", "3000", "--name", "myapp"},
		CredentialFile: "/home/ada/.config/pantech-tunnel/credential.json"}
}

func TestSystemdUnit(t *testing.T) {
	t.Parallel()
	unit, err := SystemdUnit(spec())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Description=Pantech Tunnel myapp",
		"ExecStart=/usr/local/bin/pantech-tunnel --credential-file /home/ada/.config/pantech-tunnel/credential.json http 3000 --name myapp",
		"Restart=always", "NoNewPrivileges=yes", "WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "User=") {
		t.Error("a user unit names a user")
	}
	s := spec()
	s.User = "ada"
	unit, _ = SystemdUnit(s)
	if !strings.Contains(unit, "User=ada\n") || !strings.Contains(unit, "WantedBy=multi-user.target") {
		t.Errorf("system unit:\n%s", unit)
	}
	if SystemdUnitName("myapp") != "pantech-tunnel-myapp.service" {
		t.Error("unit name")
	}
}

func TestLaunchdPlist(t *testing.T) {
	t.Parallel()
	p, err := LaunchdPlist(spec(), "/Users/ada/Library/Logs/pantech-tunnel-myapp.log")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<string>com.pantechdynamics.tunnel.myapp</string>", "<string>--credential-file</string>",
		"<string>http</string>", "<string>3000</string>", "<key>KeepAlive</key>", "pantech-tunnel-myapp.log"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q", want)
		}
	}
}

func TestWindowsArgs(t *testing.T) {
	t.Parallel()
	got := strings.Join(WindowsArgs(spec()), " ")
	if got != "service run --name myapp --credential-file /home/ada/.config/pantech-tunnel/credential.json -- http 3000 --name myapp" {
		t.Errorf("args = %q", got)
	}
}

func TestValidateRefusesInjection(t *testing.T) {
	t.Parallel()
	bad := []func(*Spec){
		func(s *Spec) { s.Name = "my app" },
		func(s *Spec) { s.Name = "../x" },
		func(s *Spec) { s.Executable = "pantech-tunnel" },
		func(s *Spec) { s.Args = append(s.Args, "x\nExecStartPre=/bin/sh") },
		func(s *Spec) { s.Args = append(s.Args, "$(id)") },
		func(s *Spec) { s.User = "root;rm" },
		func(s *Spec) { s.CredentialFile = "relative.json" },
	}
	for i, mutate := range bad {
		s := spec()
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, s)
		}
	}
}
