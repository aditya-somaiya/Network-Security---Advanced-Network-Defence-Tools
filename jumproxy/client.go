package main

import (
    "bufio"
    "flag"
    "fmt"
    "log"
    "net"
    "os"
)

func main() {
    var proxyAddr string
    flag.StringVar(&proxyAddr, "proxy", "", "Address of the client-side jumpproxy")
    flag.Parse()

    if proxyAddr == "" {
        log.Println("Proxy address is required")
        os.Exit(1)
    }

    conn, err := net.Dial("tcp", proxyAddr)
    if err != nil {
        log.Fatalf("Failed to connect to the proxy: %v", err)
    }
    defer conn.Close()
    log.Println("Connected to proxy successfully")

    // Simplified routine to read and print incoming messages
    go func() {
        reader := bufio.NewReader(conn)
		log.Println("Ready to receive data...")
        for {
            message, err := reader.ReadString('\n')  // Read until newline
			log.Printf("Received raw data: %s", message) // Log raw data
            if err != nil {
                if err == bufio.ErrBufferFull {
                    log.Println("Message too long, buffer full")
                } else if err != nil {
                    log.Printf("Failed to read from the proxy: %v\n", err)
                    return
                }
            }
            fmt.Print("Received from proxy: ", message)
        }
    }()

    // Reading and sending messages from stdin
    fmt.Println("Type messages to send, Ctrl+C to stop:")
    scanner := bufio.NewScanner(os.Stdin)
    for scanner.Scan() {
        message := scanner.Text() + "\n"  // Ensure newline at the end
        _, err := conn.Write([]byte(message))
        if err != nil {
            log.Printf("Failed to send message to the proxy: %v\n", err)
            continue  // Continue trying to send new messages
        }
    }

    if err := scanner.Err(); err != nil {
        log.Printf("Error reading from stdin: %v\n", err)
    }
}
