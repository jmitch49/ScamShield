
#ifndef SCAM_DETECTOR_H
#define SCAM_DETECTOR_H

#define MAX_FINDINGS 16
#define MAX_FINDING_LENGTH 160

#define MAX_URLS 8
#define MAX_URL_LENGTH 256

typedef struct
{
    int score;
    int finding_count;

    char findings[MAX_FINDINGS][MAX_FINDING_LENGTH];

    int url_count;
    char urls[MAX_URLS][MAX_URL_LENGTH];

} ScanResult;

/* Analyze a message and populate the scan result */
void analyze_message(const char *message, ScanResult *result);

#endif