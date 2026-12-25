package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "myvpn",
	Short: "myvpn is a proprietary vpn",
	Long:  "myvpn is a proprietary vpn created by me in order to learn how to create a cli using golang",
	Run:   func(cmd *cobra.Command, args []string) {},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "An error occured executing commands '%s'\n", err)
		os.Exit(1)
	}
}
