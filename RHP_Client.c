/*****************
Class: ECE312
Assignment: Project 02
File: RHP Client
Authors: Joshua Doyle and Vance Steele
Description: Client Program for Rose-Hulman protocol
Date: February 15, 2026
*******************/

/*** Libraries ***/
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>
#include <stdint.h>
#include <arpa/inet.h>


/*** Variables ***/
/** Configuration Values **/
#define SERVER_IP "137.112.38.47"
#define SERVER_PORT 2526
#define STUDENT_ID_LAST4 1591 //-> Josh's
/** RHP Constants **/
#define RHP_VERSION 12
#define RHP_TYPE_CONTROL 0
#define RHP_TYPE_RHMP 4
#define RHP_DSTPORT_CONTROL 0x1874
#define RHP_DSTPORT_RHMP 0x0ECE
#define BUFSIZE 1024
#define MAX_RETRIES 3
/** RHMP Constants **/
#define RHMP_COMM_ID 0x312
#define RHMP_TYPE_RESERVED 0
#define RHMP_TYPE_MESSAGE_REQUEST 4
#define RHMP_TYPE_MESSAGE_RESPONSE 6
#define RHMP_TYPE_ID_REQUEST 16
#define RHMP_TYPE_ID_RESPONSE 24

/*** Functions ***/
/***
Function: calculate_checksum
Description: Calcuate the 16-bit checksum for the data
Parameters: data - pointer to data buffer
            len - length of data in bytes
Returns: 16-bit checksum value
***/
uint16_t calculate_checksum(uint8_t *data, int len) {
    uint32_t sum = 0;
    int i;

    // Sum 16-bit words
    for (i = 0; i < len - 1; i +=2) {
        uint16_t word = data[i] | (data[i + 1] << 8);
        sum += word;
    }

    // Add last byte if length is odd
    if (len % 2 == 1) {
        sum += data[len -1];
    }

    // Fold the 32-bit sum to 16-bits
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // Returns the ones compliment
    return (uint16_t)(~sum);
}

/***
Function: verify_checksum
Description: Verifies the checksum of recieved packet
Parameters: data - pointer to packet buffer
            len - length of packet in bytes
Returns: 1 if checksum is valid else 0
***/
int verify_checksum(uint8_t *data, int len) {
    uint32_t sum = 0;
    int i;

    // Sum all 16-bit words including the checksum
    for (i = 0; i < len - 1; i += 2) {
        uint16_t word = data[i] | (data[i + 1] << 8);
        sum += word;
    }

    // Fold 32-bit sum to 16-bits
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // Result should be all 1s if checksum is valid
    return (sum == 0xFFFF);
}

/***
Function: build_rhmp_payload
Description: Constructs an RHMP message payload
Parameters: buffer - output buffer for the RHMP message
            type - RHMP message type
            payload - payload data
            payload_len - length of payload data
Returns: Total RHMP message length in bytes
***/
int build_rhmp_payload(uint8_t *buffer, uint8_t type, const uint8_t *payload, int payload_len) {
    int offset = 0;

    // CommID - 14 bits
    // Type - 6 bits
    // Fist 20 bits -> use 3 bytes
    uint32_t commid_type = (RHMP_COMM_ID & 0x3FFF) | ((type & 0x3F) << 14);
    buffer[offset++] = commid_type & 0xFF;
    buffer[offset++] = (commid_type >> 8) & 0xFF;
    buffer[offset++] = (commid_type >> 16) & 0xF;

    // Length - 12 bits
    buffer[offset - 1] |= ((payload_len & 0xFF) << 4);
    buffer[offset++] = (payload_len >> 4) & 0x0F;

    // Payload
    if (payload_len > 0 && payload != NULL) {
        memcpy(&buffer[offset], payload, payload_len);
        offset += payload_len;
    }

    return offset;
}

/***
Function: build_rhp_packet
Description: Constructs a RHP packet with payload given
Parameters: buffer - output buffer for the packet
            payload - payload string
            payload_len - length of payload
            rhp_type - RHP message type (0 - control, 4 - RHMP)
Returns: Total packet length in bytes
***/
int build_rhp_packet(uint8_t *buffer, const uint8_t *payload, int payload_len, uint8_t rhp_type) {
    int offset = 0;
    // If odd needs a buffer
    int needs_buffer;
    int total_len;
    uint16_t checksum;
    uint16_t dstPort;

    // Determine destination port based on type
    if (rhp_type == RHP_TYPE_CONTROL) {
        dstPort = RHP_DSTPORT_CONTROL;
    }
    else {
        dstPort = RHP_DSTPORT_RHMP;
    }

    // Calculate if we need padding
    needs_buffer = ((7 + payload_len) % 2 == 1);

    // Verion - 8 bits
    buffer[offset++] = RHP_VERSION;

    // Source Port - 16 bits
    buffer[offset++] = STUDENT_ID_LAST4 & 0xFF;
    buffer[offset++] = (STUDENT_ID_LAST4 >> 8) & 0xFF;


    // Destination Port - 16 bits
    buffer[offset++] = dstPort & 0xFF;
    buffer[offset++] = (dstPort >> 8) & 0xFF;

    // Length and Type
    buffer[offset++] = payload_len & 0xFF;
    buffer[offset++] = ((payload_len >> 8) & 0x0F) | ((rhp_type & 0x0F) << 4);


    // The optional buffer
    if (needs_buffer) {
        buffer[offset++] = 0x00;
    }

    // Payload
    memcpy(&buffer[offset], payload, payload_len);
    offset += payload_len;

    // Calculating the checksum - NEED TO UPDATE LATER
    buffer[offset++] = 0x00;
    buffer[offset++] = 0x00;

    total_len = offset;

    // Calculate checksum over the whole packet
    checksum = calculate_checksum(buffer, total_len - 2);

    // Insert the checksum at the end
    buffer[total_len - 2] = checksum & 0xFF;
    buffer[total_len - 1] = (checksum >> 8) & 0xFF;

    return total_len;
}

/***
Function: parse_rhmp_payload
Description: Parses and displays RHMP message fields from RHP payload
Parameters: buffer - RHMP payload buffer
            len - length of RHMP payload
Returns: void
***/
void parse_rhmp_payload(uint8_t *buffer, int len) {
    int offset = 0;
    uint32_t commid_type_length;
    uint16_t commID;
    uint8_t type;
    uint16_t payload_length;

    if (len < 4) {
        printf("  Error: RHMP payload too short\n");
        return;
    }

    // Parse CommID - 14 bits, Type - 6 bits, Length - 12 bits
    // 4 bytes
    commid_type_length = buffer[offset] |
                         (buffer[offset + 1] << 8) |
                         (buffer[offset + 2] << 16) |
                         (buffer[offset + 3] << 24);

    commID = commid_type_length & 0x3FFF;
    type = (commid_type_length >> 14) & 0x3F;
    payload_length = (commid_type_length >> 20) & 0xFFF;

    offset += 4;

    printf("  === RHMP Fields ===\n");
    printf("  CommID: %d (0x%04X)\n", commID, commID);
    printf("  RHMP Type: %d\n", type);
    printf("  RHMP Payload Length: %d\n", payload_length);

    // Parse payload based on the type
    if (payload_length > 0 && offset + payload_length <= len) {
        if (type == RHMP_TYPE_MESSAGE_RESPONSE) {
            // ASCII string message
            printf("  RHMP message: ");
            for (int i = 0; i < payload_length; i++) {
                printf("%c", buffer[offset + i]);
            }
            printf("\n");
        }
        else if (type == RHMP_TYPE_ID_RESPONSE) {
            // 32-bit unsigned integer
            if (payload_length >= 4) {
                uint32_t id = buffer[offset] |
                              (buffer[offset + 1] << 8) |
                              (buffer[offset + 2] << 16) |
                              (buffer[offset + 3] << 24);
                printf("  RHMP ID: %u (0x%08X)\n", id, id);
            }
        }
    }
}

/***
Function: parse_rhp_response
Descriptoon: Pases and displays the fields from the revieved RHP packet
Parameters: buffer - revieved packet buffer
            len - length of recieved packet
Returns: 1 if packet is valid, else 0
***/
int parse_rhp_response(uint8_t *buffer, int len) {
    int offset = 0;
    uint8_t version;
    uint16_t srcPort, dstPort;
    uint16_t length_type;
    uint16_t payload_length;
    uint8_t type;
    uint16_t checksum;

    printf("\nMessage revieved:\n");

    // Verify that it is at least minimum packet size -> 1+2+2+2+2 = 9
    if (len < 9) {
        printf("Error: Packet is too short (%d bytes)\n", len);
        return 0;
    }

    // Checksum verification
    if (!verify_checksum(buffer, len)) {
        printf("Checksum verification failed\n");

        // Get checksum to dsiplay
        checksum = buffer[len - 2] | (buffer[len - 1] << 8);
        printf("Recieved checksum: 0x%04X\n", checksum);
        printf("Calculated checksum should be: 0x%04X\n", calculate_checksum(buffer, len - 2));
        return 0;
    }

    // Parse the version
    version = buffer[offset++];
    printf("  RHP version: %d\n", version);

    // Parse source port
    srcPort = buffer[offset] | (buffer[offset + 1] << 8);
    offset += 2;
    printf("  Source port: %d (0x%04X)\n", srcPort, srcPort);

    // Parse destination port
    dstPort = buffer[offset] | (buffer[offset + 1] << 8);
    offset += 2;
    printf("  Destination port: %d (0x%04X)\n", dstPort, dstPort);

    // Parse length and type
    length_type = buffer[offset] | (buffer[offset + 1] << 8);
    offset += 2;
    payload_length = length_type & 0x0FFF;
    type = (length_type >> 12) & 0x0F;
    printf("  RHP type: %d\n", type);
    printf("  Length: %d\n", payload_length);


    // Check for the buffer byte
    if ((7 + payload_length) % 2 == 1) {
        offset++; // Skips padding byte
    }


    // Extract the payload were basically spies
    if (payload_length > 0 && offset + payload_length <= len - 2) {
        if (type == RHP_TYPE_CONTROL) {
            // Control message - ASCII String
            printf("  RHP Control Payload: ");
            for (int i = 0; i < payload_length; i++) {
                printf("%c", buffer[offset + i]);
            }
            printf("\n");
        }
        else if (type == RHP_TYPE_RHMP) {
            // RHMP message - parse RHMP fields
            parse_rhmp_payload(&buffer[offset], payload_length);
        }
    }
    offset += payload_length;

    // Parse checksum
    checksum = buffer[offset] | (buffer[offset + 1] << 8);
    printf("  Checksum: 0x%04X\n", checksum);
    printf("  Checksum passed.\n");

    return 1;
}

/***
Function: send_and_recieve
Description: Sends a packet and wiats for valid reponse with retry logic
Parameters: clientSocket - socket descriptor
            serverAddr - server address structure
            send_buffer - buffer containing packet to send
            packet_len - length of packet to send
            recv_buffer - buffer for receiving a response
            message description - description for logging
Returns: 1 if successful, 0 if failed after the retries
***/
int send_and_recieve(int clientSocket, struct sockaddr_in *serverAddr, uint8_t *send_buffer, int packet_len, uint8_t *recv_buffer, const char *message_description) {
    int retry_count = 0;
    int valid_response = 0;
    int nBytes;

    printf("\n=========================\n");
    printf("Sending: %s\n", message_description);
    printf("Packet length: %d bytes\n", packet_len);

    // Send and recieve loop with retry logic
    while (!valid_response && retry_count < MAX_RETRIES) {
        // Send message to server
        if (sendto(clientSocket, send_buffer, packet_len, 0,
                   (struct sockaddr *)serverAddr,
                    sizeof(*serverAddr)) < 0) {
            perror("Sendto failed");
            return 0;
        }

        if (retry_count > 0) {
            printf("\nRetry attempt %d...\n", retry_count);
        }

        // Recieve response from server
        memset(recv_buffer, 0, BUFSIZE);
        nBytes = recvfrom(clientSocket, recv_buffer, BUFSIZE, 0, NULL, NULL);

        if (nBytes < 0) {
            perror("Recvfrom failed");
            return 0;
        }

        printf("Recieved %d bytes from server\n", nBytes);

        // Parse and validate response
        valid_response = parse_rhp_response(recv_buffer, nBytes);
        if (!valid_response) {
            retry_count++;
            printf("\nInvalid response revieved, resending request...\n");
        }
    }
    if (!valid_response) {
        printf("\nFailed to recieve valid response after %d attempts\n", MAX_RETRIES);
        return 0;
    }

    return 1;
}

int main() {
    int clientSocket;
    uint8_t send_buffer[BUFSIZE];
    uint8_t recv_buffer[BUFSIZE];
    uint8_t rhmp_buffer[BUFSIZE];
    struct sockaddr_in serverAddr, clientAddr;
    int packet_len, rhmp_len;

    /* Create UDP socket */
    if ((clientSocket = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("cannot create socket\n");
        return 1;
    }

    /* Bind the socket to any valid IP address and a specific port */
    /* Configure settings in address struct */
    memset((char *) &clientAddr, 0, sizeof(clientAddr));
    clientAddr.sin_family = AF_INET;
    clientAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    serverAddr.sin_port = htons(0);

    /* Bind socket with address struct */
    if (bind(clientSocket, (struct sockaddr *) &clientAddr, sizeof(clientAddr)) < 0) {
        perror("bind failed");
        close(clientSocket);
        return 1;
    }

    // Configure server Address
    memset((char *) &serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(SERVER_PORT);
    serverAddr.sin_addr.s_addr = inet_addr(SERVER_IP);

    printf("Sending 4 messages to server...\n");
    printf("===============================\n");

    // Message 1: RHP Control "hi"
    const char *msg1 = "hi";
    packet_len = build_rhp_packet(send_buffer, (const uint8_t *)msg1,
                                  strlen(msg1), RHP_TYPE_CONTROL);
    if (!send_and_recieve(clientSocket, &serverAddr, send_buffer,
        packet_len, recv_buffer, "RHP Control message: 'hi'")) {
        close(clientSocket);
        return 1;
    }

    // Message 2: RHP Control with "hello
    const char *msg2 = "hello";
    packet_len = build_rhp_packet(send_buffer, (const uint8_t *)msg2,
                                  strlen(msg2), RHP_TYPE_CONTROL);
    if (!send_and_recieve(clientSocket, &serverAddr, send_buffer,
        packet_len, recv_buffer, "RHP Control message: 'hello'")) {
        close(clientSocket);
        return 1;
    }

    // Message 3: RHMP Message_Request
    rhmp_len = build_rhmp_payload(rhmp_buffer, RHMP_TYPE_MESSAGE_REQUEST, NULL, 0);
    packet_len = build_rhp_packet(send_buffer, rhmp_buffer, rhmp_len, RHP_TYPE_RHMP);
    if (!send_and_recieve(clientSocket, &serverAddr, send_buffer,
        packet_len, recv_buffer, "RHMP Message_Request")) {
        close(clientSocket);
        return 1;
    }

    // Message 4: RHMP ID_Request
    rhmp_len = build_rhmp_payload(rhmp_buffer, RHMP_TYPE_ID_REQUEST, NULL, 0);
    packet_len = build_rhp_packet(send_buffer, rhmp_buffer, rhmp_len, RHP_TYPE_RHMP);
    if (!send_and_recieve(clientSocket, &serverAddr, send_buffer,
        packet_len, recv_buffer, "RHMP ID_Request")) {
        close(clientSocket);
        return 1;
    }


    printf("===============================\n");
    printf("All 4 messages sent and revieved successfully\n");
    printf("===============================\n");

    close(clientSocket);
    return 0;
}

