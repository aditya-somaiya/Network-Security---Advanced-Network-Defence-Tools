// server.go
package main

import (
	"log"
	"net"
)

func main() {
	listener, err := net.Listen("tcp", ":8000")
	if err != nil {
		log.Fatalf("Failed to listen on port 8000: %v", err)
	}
	defer listener.Close()
	log.Println("Echo server listening on port 8000")

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Failed to accept connection: %v", err)
			continue
		}

		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, 1024)

	for {
		n, err := conn.Read(buffer)
		if err != nil {
			log.Printf("Error reading from connection: %v", err)
			return
		}

		log.Printf("Received: %s", string(buffer[:n]))
		if _, err := conn.Write(buffer[:n]); err != nil {
			log.Printf("Error writing to connection: %v", err)
			return
		}
	}
}
