// goredischeck: go-redis connects, writes and reads.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Println("GOREDIS ERR", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	opt, err := redis.ParseURL(os.Getenv("RURL"))
	if err != nil {
		return err
	}
	c := redis.NewClient(opt)
	defer c.Close()
	if err := c.Set(ctx, "live:goredis", "from go-redis", 0).Err(); err != nil {
		return err
	}
	value, err := c.Get(ctx, "live:goredis").Result()
	if err != nil {
		return err
	}
	count, err := c.Incr(ctx, "live:count").Result()
	if err != nil {
		return err
	}
	fmt.Printf("GOREDIS OK value='%s' count=%d\n", value, count)
	return nil
}
