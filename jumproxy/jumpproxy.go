package main

import (
    "bufio"
    "crypto/aes"
    "crypto/cipher"
    "crypto/rand"
    "encoding/hex"
    "flag"
    "io"
    "log"
    "net"
    "encoding/binary"
    "os"
)

func main() {
    var mode, serverListenPort, keyHex, serverProxyAddr, destination, destinationPort string
    flag.StringVar(&mode, "mode", "", "Mode: server or client")
    flag.StringVar(&serverListenPort, "serverListen", "", "Listen port for server-side jumpproxy")
    flag.StringVar(&keyHex, "key", "", "Encryption key in hex format")
    flag.StringVar(&serverProxyAddr, "serverProxyAddr", "", "Address of the server-side jumpproxy for client mode")
    flag.StringVar(&destination, "dest", "", "Destination address for server mode")
    flag.StringVar(&destinationPort, "dport", "", "Destination port for server mode")
    flag.Parse()

    if keyHex == "" {
        log.Fatal("An encryption key must be provided")
    }

    key, err := hex.DecodeString(keyHex)
    if err != nil {
        log.Fatalf("Failed to decode hex key: %v", err)
    }

    log.Printf("Starting jumpproxy in %s mode\n", mode)

    switch mode {
    case "server":
        if serverListenPort == "" || destination == "" || destinationPort == "" {
            log.Fatal("Server listen port, destination address, and destination port must be provided in server mode")
        }
        runServer(serverListenPort, key, destination, destinationPort)
    case "client":
        if serverProxyAddr == "" {
            log.Fatal("Server proxy address must be provided in client mode")
        }
        runClientProxy(serverProxyAddr, key)
    default:
        log.Fatalf("Invalid mode: %s. Use 'server' or 'client'.", mode)
    }
}

func runServer(listenPort string, key []byte, destination, destinationPort string) {
    listener, err := net.Listen("tcp", ":"+listenPort)
    if err != nil {
        log.Fatalf("Failed to listen on port %s: %v", listenPort, err)
    }
    defer listener.Close()
    log.Printf("Server listening on port %s\n", listenPort)

    for {
        conn, err := listener.Accept()
        if err != nil {
            log.Printf("Failed to accept connection: %v", err)
            continue
        }

        log.Println("Accepted a new connection in server mode")
        go handleServerConnection(conn, key, destination, destinationPort)
    }
}

func handleServerConnection(clientConn net.Conn, key []byte, destination, destinationPort string) {
    defer clientConn.Close()

    destConn, err := net.Dial("tcp", destination+":"+destinationPort)
    if err != nil {
        log.Printf("Failed to connect to destination: %v", err)
        return
    }
    defer destConn.Close()

    block, err := aes.NewCipher(key)
    if err != nil {
        log.Printf("Failed to create cipher: %v", err)
        return
    }
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        log.Printf("Failed to create GCM: %v", err)
        return
    }

    // Start goroutine for reading from client, decrypting, and writing to destination
    go func() {
        reader := bufio.NewReader(clientConn)
        for {
            // Read the length of the encrypted block
            lenBytes := make([]byte, 4)
            if _, err := io.ReadFull(reader, lenBytes); err != nil {
                if err != io.EOF {
                    log.Printf("Error reading length prefix: %v", err)
                }
                return
            }
            length := binary.BigEndian.Uint32(lenBytes)

            encryptedBlock := make([]byte, length)
            if _, err := io.ReadFull(reader, encryptedBlock); err != nil {
                log.Printf("Failed to read encrypted block: %v", err)
                return
            }

            nonce, ciphertext := encryptedBlock[:gcm.NonceSize()], encryptedBlock[gcm.NonceSize():]
            plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
            if err != nil {
                log.Printf("Failed to decrypt data: %v", err)
                continue
            }

            if _, err := destConn.Write(plaintext); err != nil {
                log.Printf("Failed to write to destination: %v", err)
                return
            }
        }
    }()

    // Read from destination, encrypt, and send back to client
    respBuffer := make([]byte, 2048) // Consider making this buffer size configurable
    for {
        n, err := destConn.Read(respBuffer)
        if err != nil {
            if err != io.EOF {
                log.Printf("Error reading from destination: %v", err)
            }
            return
        }

        nonce := make([]byte, gcm.NonceSize())
        if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
            log.Printf("Failed to generate nonce for response: %v", err)
            return
        }
        ciphertext := gcm.Seal(nonce, nonce, respBuffer[:n], nil)

        lenBytes := make([]byte, 4)
        binary.BigEndian.PutUint32(lenBytes, uint32(len(ciphertext)))
        if _, err := clientConn.Write(lenBytes); err != nil {
            log.Printf("Failed to write length prefix: %v", err)
            return
        }

        if _, err := clientConn.Write(ciphertext); err != nil {
            log.Printf("Failed to write encrypted response back to client: %v", err)
            return
        }
    }
}


func runClientProxy(serverProxyAddr string, key []byte) {
    log.Printf("Client mode started. Connecting to server proxy at %s\n", serverProxyAddr)

    conn, err := net.Dial("tcp", serverProxyAddr)
    if err != nil {
        log.Fatalf("Failed to connect to server-side jumpproxy: %v", err)
    }
    defer conn.Close()

    block, err := aes.NewCipher(key)
    if err != nil {
        log.Printf("Failed to create cipher in client-side proxy: %v", err)
        return
    }
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        log.Printf("Failed to create GCM in client-side proxy: %v", err)
        return
    }

    go forwardAndEncrypt(os.Stdin, conn, gcm)
    forwardAndDecrypt(conn, os.Stdout, gcm)
}

func forwardAndEncrypt(src io.Reader, dst io.Writer, gcm cipher.AEAD) {
    reader := bufio.NewReader(src)
    buffer := make([]byte, 2048) // Example buffer size, consider making this configurable

    for {
        n, err := reader.Read(buffer)
        if n > 0 {
            nonce := make([]byte, gcm.NonceSize())
            if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
                log.Printf("Failed to generate nonce: %v", err)
                break
            }

            ciphertext := gcm.Seal(nonce, nonce, buffer[:n], nil)

            // Prepend the encrypted data with its length
            lenBytes := make([]byte, 4)
            binary.BigEndian.PutUint32(lenBytes, uint32(len(ciphertext)))
            if _, err := dst.Write(lenBytes); err != nil {
                log.Printf("Failed to write length prefix: %v", err)
                break
            }

            if _, err := dst.Write(ciphertext); err != nil {
                log.Printf("Failed to write encrypted data: %v", err)
                break
            }
        }
        if err != nil {
            if err != io.EOF {
                log.Printf("Error reading from source: %v", err)
            }
            break
        }
    }
}

func forwardAndDecrypt(src io.Reader, dst io.Writer, gcm cipher.AEAD) {
    reader := bufio.NewReader(src)
    for {
        // Read the length of the encrypted block
        lenBytes := make([]byte, 4)
        if _, err := io.ReadFull(reader, lenBytes); err != nil {
            if err != io.EOF {
                log.Printf("Failed to read length prefix: %v", err)
            }
            break
        }
        length := binary.BigEndian.Uint32(lenBytes)

        encryptedBlock := make([]byte, length)
        if _, err := io.ReadFull(reader, encryptedBlock); err != nil {
            log.Printf("Failed to read encrypted block: %v", err)
            break
        }

        nonce, ciphertext := encryptedBlock[:gcm.NonceSize()], encryptedBlock[gcm.NonceSize():]
        plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
        if err != nil {
            log.Printf("Failed to decrypt data: %v", err)
            continue
        }

        if _, err := dst.Write(plaintext); err != nil {
            log.Printf("Failed to write decrypted data: %v", err)
            break
        }
    }
}
