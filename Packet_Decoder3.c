//Name: Alex Solomon
//Date: 5/25/2025
//Assignment: CS450 - Packet Decoder 3

//Defines
#define _CRT_SECURE_NO_WARNINGS

//Includes
#include <stdio.h>

//DRIVER
int main(int argc, char* argv[]) 
{
    FILE* inputFile;
    int currentByte, byteIndex;
    int returnCode = 0, payloadCount = 0;

    // Ethernet Header fields
    int typeByteHigh, typeByteLow, etherType;

    // IPv4 Header fields
    int ipVersion, ipHeaderLength;
    int serviceByte, dscp, ecnBits;
    int totalLength, totalLengthHigh, totalLengthLow;
    int idHigh, idLow, identification;
    int flagsOffsetHigh, flagsOffsetLow, flags, fragmentOffset;
    int ttl, protocol;
    int checksumHigh, checksumLow, headerChecksum;
    int ip1, ip2, ip3, ip4;
    int ipd1, ipd2, ipd3, ipd4;

    // TCP Header fields
    int srcPortHigh, srcPortLow, destPortHigh, destPortLow;
    unsigned int seq, ack;
    int offsetAndFlags1, offsetAndFlags2;
    int tcpOffset, tcpFlags;
    int winHigh, winLow, winSize;
    int tcpChecksumHigh, tcpChecksumLow, tcpChecksum;
    int urgHigh, urgLow, urgPointer;

    int optionsLength, optionWordIndex;

    //check command line arguments
    if (argc < 2) 
    {
        printf("Usage: PacketDecode3 <filename>\n");
        return 1;
    }

    //attempt to open the file
    inputFile = fopen(argv[1], "rb");
    
    //error handling for file opening
    if (!inputFile) 
    {
        printf("Error: Cannot open file '%s'\n", argv[1]);
        return 2;
    }

    // Ethernet Header
    printf("Ethernet Header:\n---------------\n");
    printf("Destination MAC:   ");
    for (byteIndex = 0; byteIndex < 5; byteIndex++) 
    {
        currentByte = fgetc(inputFile);
        printf("%02X:", currentByte);
    }
    printf("%02X\n", fgetc(inputFile));

    printf("Source MAC:        ");
    for (byteIndex = 0; byteIndex < 5; byteIndex++) 
    {
        currentByte = fgetc(inputFile);
        printf("%02X:", currentByte);
    }
    printf("%02X\n", fgetc(inputFile));

    typeByteHigh = fgetc(inputFile);
    typeByteLow = fgetc(inputFile);
    etherType = (typeByteHigh << 8) | typeByteLow;
    printf("Type:              0x%04X\n\n", etherType);

    // IPv4 Header
    printf("IPv4 Header:\n------------\n");
    currentByte = fgetc(inputFile);
    ipVersion = (currentByte >> 4) & 0xF;
    ipHeaderLength = currentByte & 0xF;
    printf("Version:           %d\n", ipVersion);
    printf("Header Length:     0x%X\n", ipHeaderLength);

    serviceByte = fgetc(inputFile);
    dscp = (serviceByte >> 2) & 0x3F;
    ecnBits = serviceByte & 0x3;
    printf("DSCP:              0x%02X\n", dscp);
    if (ecnBits == 0)
        printf("ECN:               Non-ECT (%d)\n", ecnBits);
    else if (ecnBits == 3)
        printf("ECN:               Congestion Experienced (%d)\n", ecnBits);
    else
        printf("ECN:               ECN-Capable (%d)\n", ecnBits);

    totalLengthHigh = fgetc(inputFile);
    totalLengthLow = fgetc(inputFile);
    totalLength = (totalLengthHigh << 8) | totalLengthLow;
    printf("Total Length:      %d\n", totalLength);

    idHigh = fgetc(inputFile);
    idLow = fgetc(inputFile);
    identification = (idHigh << 8) | idLow;
    printf("Identification:    0x%04X\n", identification);

    flagsOffsetHigh = fgetc(inputFile);
    flagsOffsetLow = fgetc(inputFile);
    flags = (flagsOffsetHigh >> 5) & 0x7;
    fragmentOffset = ((flagsOffsetHigh & 0x1F) << 8) | flagsOffsetLow;
    if (flags & 0x2)
        printf("Flags:             Don't Fragment\n");
    else if (flags & 0x1)
        printf("Flags:             More Fragments\n");
    else
        printf("Flags:             No Flag Set\n");
    printf("Fragment Offset:   %d\n", fragmentOffset);

    ttl = fgetc(inputFile);
    printf("TTL:               %d\n", ttl);

    protocol = fgetc(inputFile);
    printf("Protocol:          %d\n", protocol);

    checksumHigh = fgetc(inputFile);
    checksumLow = fgetc(inputFile);
    headerChecksum = (checksumHigh << 8) | checksumLow;
    printf("Header Checksum:   0x%04X\n", headerChecksum);

    ip1 = fgetc(inputFile);
    ip2 = fgetc(inputFile);
    ip3 = fgetc(inputFile);
    ip4 = fgetc(inputFile);
    printf("Source IP:         %d.%d.%d.%d\n", ip1, ip2, ip3, ip4);

    ipd1 = fgetc(inputFile);
    ipd2 = fgetc(inputFile);
    ipd3 = fgetc(inputFile);
    ipd4 = fgetc(inputFile);
    printf("Destination IP:    %d.%d.%d.%d\n", ipd1, ipd2, ipd3, ipd4);

    //IP options
    optionsLength = (ipHeaderLength * 4) - 20;
    if (optionsLength > 0) 
    {
        printf("Options:\n");
        optionWordIndex = 1;
        for (byteIndex = 0; byteIndex < optionsLength / 4; byteIndex++) 
        {
            printf("Option word %d:     %02X %02X %02X %02X\n", optionWordIndex++,
                   fgetc(inputFile), fgetc(inputFile), fgetc(inputFile), fgetc(inputFile));
        }
    } 
    else 
    {
        printf("Options:           No options\n");
    }

    // TCP Header
    printf("\nTCP Header:\n-----------\n");
    srcPortHigh = fgetc(inputFile);
    srcPortLow = fgetc(inputFile);
    printf("Source Port:       %d\n", (srcPortHigh << 8) | srcPortLow);

    destPortHigh = fgetc(inputFile);
    destPortLow = fgetc(inputFile);
    printf("Destination Port:  %d\n", (destPortHigh << 8) | destPortLow);

    seq = (fgetc(inputFile) << 24) | (fgetc(inputFile) << 16) | (fgetc(inputFile) << 8) | fgetc(inputFile);
    printf("Sequence Number:   %u\n", seq);

    ack = (fgetc(inputFile) << 24) | (fgetc(inputFile) << 16) | (fgetc(inputFile) << 8) | fgetc(inputFile);
    printf("Acknowledgment Number: %u\n", ack);

    offsetAndFlags1 = fgetc(inputFile);
    offsetAndFlags2 = fgetc(inputFile);
    tcpOffset = (offsetAndFlags1 >> 4) & 0xF;
    tcpFlags = ((offsetAndFlags1 & 0x1) << 8) | offsetAndFlags2;

    const char* flagText = (tcpFlags & 0x10) ? "ACK" : ((tcpFlags & 0x02) ? "SYN" : "None");
    printf("Flags:             %s\n", flagText);

    winHigh = fgetc(inputFile);
    winLow = fgetc(inputFile);
    winSize = (winHigh << 8) | winLow;
    printf("Window Size:       %d\n", winSize);

    tcpChecksumHigh = fgetc(inputFile);
    tcpChecksumLow = fgetc(inputFile);
    tcpChecksum = (tcpChecksumHigh << 8) | tcpChecksumLow;
    printf("Checksum:          0x%04X\n", tcpChecksum);

    urgHigh = fgetc(inputFile);
    urgLow = fgetc(inputFile);
    urgPointer = (urgHigh << 8) | urgLow;
    printf("Urgent Pointer:    %d\n", urgPointer);

    //TCP options
    int tcpOptionsLen = (tcpOffset * 4) - 20;
    if (tcpOptionsLen > 0) 
    {
        printf("Options:\n");
        optionWordIndex = 1;
        for (byteIndex = 0; byteIndex < tcpOptionsLen / 4; byteIndex++) 
        {
            printf("Option word %d:     %02X %02X %02X %02X\n", optionWordIndex++,
                   fgetc(inputFile), fgetc(inputFile), fgetc(inputFile), fgetc(inputFile));
        }
    } 
    else 
    {
        printf("Options:           No options\n");
    }

    //payload
    printf("\nPayload:\n");
    while ((currentByte = fgetc(inputFile)) != EOF) 
    {
        printf("%02X ", currentByte);
        if (++payloadCount % 32 == 0)
            printf("\n");
        else if (payloadCount % 8 == 0)
            printf("  ");
    }
    if (payloadCount % 32 != 0) printf("\n");

    //close the file
    fclose(inputFile);

    //return appropriate code
    return returnCode;
}
