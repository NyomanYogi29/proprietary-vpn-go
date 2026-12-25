package config

import (
	"log"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type Config struct {
	PORT int64
	MTU  int64
}

var AppConfig *Config

func Load() {
	if err := godotenv.Load(); err != nil {
		log.Fatal("No env file exists")
	}

	AppConfig = &Config{
		PORT: GetEnvInt("PORT", 51820),
		MTU:  GetEnvInt("MTU", 1280),
	}
}

func getEnv(key string, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

func GetEnvInt(key string, fallback int64) int64 {
	if rawValue, exists := os.LookupEnv(key); exists {
		if value, err := strconv.ParseInt(rawValue, 10, 64); err == nil {
			return value
		}
	}
	return fallback
}
