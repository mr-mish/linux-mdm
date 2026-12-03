package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"github.com/mr-mish/linux-mdm/internal/groups"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// groupFile is a group as written in YAML.
type groupFile struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Smart       bool   `yaml:"smart"`
	Criteria    []struct {
		AndOr    string `yaml:"and_or"`
		Open     bool   `yaml:"open"`
		Field    string `yaml:"field"`
		Operator string `yaml:"operator"`
		Value    string `yaml:"value"`
		Close    bool   `yaml:"close"`
	} `yaml:"criteria"`
	Members []string `yaml:"members"`
}

// attributeFile is an extension attribute as written in YAML.
type attributeFile struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	DataType    string   `yaml:"data_type"`
	InputType   string   `yaml:"input_type"`
	Script      string   `yaml:"script"`
	Choices     []string `yaml:"choices"`
	Enabled     *bool    `yaml:"enabled"`
}

func readYAML(args []string, name string, out any) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	file := fs.String("f", "", "YAML file")
	fs.Parse(args)
	if *file == "" {
		die("usage: mdmctl %s -f FILE.yaml", name)
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		die("%v", err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		die("%s: %v", *file, strings.TrimPrefix(err.Error(), "yaml: "))
	}
}

func groupApply(args []string) {
	var f groupFile
	readYAML(args, "group apply", &f)
	if f.Name == "" {
		die("name is required")
	}
	req := server.GroupRequest{Description: f.Description, Smart: f.Smart, Members: f.Members}
	for _, c := range f.Criteria {
		req.Criteria = append(req.Criteria, groups.Criterion{AndOr: c.AndOr, Open: c.Open, Field: c.Field, Operator: c.Operator, Value: c.Value, Close: c.Close})
	}
	var g server.GroupView
	call("PUT", "/v1/admin/groups/"+f.Name, req, &g)
	kind := "Static"
	if g.Smart {
		kind = "Smart"
	}
	fmt.Printf("%s group %s: %d devices.\n", kind, g.Name, len(g.Members))
}

func groupList() {
	var gs []server.GroupView
	call("GET", "/v1/admin/groups", nil, &gs)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "GROUP\tTYPE\tDEVICES\tUSED BY\tDESCRIPTION")
	for _, g := range gs {
		kind := "static"
		if g.Smart {
			kind = "smart"
		}
		used := strings.Join(g.UsedBy, ", ")
		if used == "" {
			used = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", g.Name, kind, len(g.Members), used, g.Description)
	}
	w.Flush()
}

func groupShow(name string) {
	var g server.GroupView
	call("GET", "/v1/admin/groups/"+name, nil, &g)
	fmt.Printf("Group %s", g.Name)
	if g.Description != "" {
		fmt.Printf(": %s", g.Description)
	}
	fmt.Println()
	if g.Smart {
		fmt.Println("Criteria:")
		for i, c := range g.Criteria {
			join := "     "
			if i > 0 {
				join = fmt.Sprintf("%-5s", c.AndOr)
			}
			open, cls := "", ""
			if c.Open {
				open = "( "
			}
			if c.Close {
				cls = " )"
			}
			fmt.Printf("  %s %s%s %s %q%s\n", join, open, c.Field, c.Operator, c.Value, cls)
		}
	}
	var devs []server.DeviceView
	call("GET", "/v1/admin/devices", nil, &devs)
	host := map[string]string{}
	for _, d := range devs {
		host[d.ID] = d.Hostname
	}
	fmt.Printf("Members (%d):\n", len(g.Members))
	for _, m := range g.Members {
		fmt.Printf("  %s  %s\n", m, host[m])
	}
	if len(g.UsedBy) > 0 {
		fmt.Printf("Used by profiles: %s\n", strings.Join(g.UsedBy, ", "))
	}
}

func attributeApply(args []string) {
	var f attributeFile
	readYAML(args, "attribute apply", &f)
	if f.Name == "" {
		die("name is required")
	}
	var a store.Attribute
	call("PUT", "/v1/admin/attributes/"+f.Name, server.AttributeRequest{
		Description: f.Description, DataType: f.DataType, InputType: f.InputType, Script: f.Script, Choices: f.Choices, Enabled: f.Enabled,
	}, &a)
	fmt.Printf("Extension attribute %s (%s, %s). Devices report it as %s.\n", a.Name, a.InputType, a.DataType, a.Key())
}

func attributeList() {
	var as []store.Attribute
	call("GET", "/v1/admin/attributes", nil, &as)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ATTRIBUTE\tFIELD\tINPUT\tDATA TYPE\tENABLED\tDESCRIPTION")
	for _, a := range as {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%v\t%s\n", a.Name, a.Key(), a.InputType, a.DataType, a.Enabled, a.Description)
	}
	w.Flush()
}

func inventoryFields() {
	var fs []server.InventoryField
	call("GET", "/v1/admin/inventory/fields", nil, &fs)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FIELD\tTYPE\tOPERATORS\tSEEN VALUES")
	for _, f := range fs {
		vals := strings.Join(f.Values, ", ")
		if len(vals) > 50 {
			vals = vals[:47] + "..."
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", f.Key, f.Type, strings.Join(f.Operators, " | "), vals)
	}
	w.Flush()
}
