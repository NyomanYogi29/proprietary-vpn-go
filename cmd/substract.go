package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var substractCmd = &cobra.Command{
	Use:     "substract",
	Aliases: []string{"addition"},
	Short:   "Substract any 2 numbers",
	Long:    "Carry out substraction of any given 2 numbers",
	Args:    cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("Addition of %s - %s = %s\n\n", args[0], args[1], Substract(args[0], args[1]))
	},
}

func init() {
	rootCmd.AddCommand(substractCmd)
}
