package cmd

import (
	"fmt"
	"strconv"
)

// This is only for learning purpose currently
// This file does not deserved to use for Additio or Substraction example :)

func Add(first string, second string) (result string) {
	num1, err := strconv.ParseFloat(first, 64)
	if err != nil {
		fmt.Printf("Error converting first number: %s", first)
		return
	}

	num2, err := strconv.ParseFloat(second, 64)
	if err != nil {
		fmt.Printf("Error converting second number: %s", second)
		return
	}

	return fmt.Sprintf("%f", num1+num2)
}

func Substract(first string, second string) (result string) {
	num1, err := strconv.ParseFloat(first, 64)
	if err != nil {
		fmt.Printf("Error converting first number: %s", first)
		return
	}

	num2, err := strconv.ParseFloat(second, 64)
	if err != nil {
		fmt.Printf("Error converting second number: %s", second)
		return
	}

	return fmt.Sprintf("%f", num1-num2)
}
