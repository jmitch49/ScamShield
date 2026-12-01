
#ifndef SCAM_DETECTOR_H
#define SCAM_DETECTOR_H

#define MAX_FINDINGS 16
#define MAX_FINDING_LENGTH 160

typedef struct
{
    int score;
    int finding_count;

    char findings[MAX_FINDINGS][MAX_FINDING_LENGTH];

} ScanResult;

/* Analyze a message and populate the scan result */
void analyze_message(const char *message, ScanResult *result);

#endif