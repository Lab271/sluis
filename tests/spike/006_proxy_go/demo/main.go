// Demo module for spike 006: built through the proxy. Its dependencies cover
// an upper-case module path (BurntSushi), a vanity import path (golang.org/x),
// gopkg.in, and a deprecated module (github.com/golang/protobuf).
package main

import (
	"fmt"

	"github.com/BurntSushi/toml"
	"github.com/golang/protobuf/proto"
	"github.com/google/uuid"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"gopkg.in/yaml.v3"
)

func main() {
	var v struct{ Name string }
	_, _ = toml.Decode(`Name = "sluis"`, &v)
	out, _ := yaml.Marshal(v)
	fmt.Println(cases.Title(language.Dutch).String(v.Name), uuid.NewString(), proto.Size(nil), string(out))
}
