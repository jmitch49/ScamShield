
#include <stdio.h>
#include <string.h>
#include <glib.h>

#include "scam_detector.h"
#include "risk_score.h"

/* A detection rule contains a phrase, explanation, and points */
typedef struct
{
    const char *keyword;
    const char *explanation;
    int points;

} DetectionRule;

/* Initial collection of suspicious phrases */
static const DetectionRule rules[] =
{
    {
        "password",
        "Requests or mentions a password.",
        20
    },
    {
        "social security",
        "Mentions sensitive Social Security information.",
        25
    },
    {
        "verification code",
        "Requests a potentially sensitive verification code.",
        25
    },
    {
        "gift card",
        "Mentions gift card payments, a common scam tactic.",
        25
    },
    {
        "wire transfer",
        "Requests a potentially suspicious wire transfer.",
        25
    },
    {
        "urgent",
        "Uses urgent language to pressure the recipient.",
        15
    },
    {
        "immediately",
        "Pressures the recipient to act immediately.",
        10
    },
    {
        "account suspended",
        "Threatens account suspension.",
        15
    },
    {
        "click here",
        "Encourages clicking an embedded link.",
        10
    },
    {
        "confirm your account",
        "Requests account confirmation.",
        15
    },
    {
        "bank account",
        "Mentions banking information.",
        5
    },
    {
        "payment",
        "Mentions a payment request.",
        10
    }
};

#define RULE_COUNT (sizeof(rules) / sizeof(rules[0]))

/* Analyze the message */
void analyze_message(const char *message, ScanResult *result)
{
    int total_points = 0;

    if (result == NULL)
    {
        return;
    }

    /* Initialize results */
    result->score = 0;
    result->finding_count = 0;

    if (message == NULL)
    {
        return;
    }

    /* Convert message to lowercase */
    char *lower_message = g_ascii_strdown(message, -1);

    if (lower_message == NULL)
    {
        return;
    }

    /* Check every detection rule */
    for (size_t i = 0; i < RULE_COUNT; i++)
    {
        if (strstr(lower_message, rules[i].keyword) != NULL)
        {
            total_points += rules[i].points;

            /* Store the explanation */
            if (result->finding_count < MAX_FINDINGS)
            {
                snprintf(
                    result->findings[result->finding_count],
                    MAX_FINDING_LENGTH,
                    "%s",
                    rules[i].explanation
                );

                result->finding_count++;
            }
        }
    }

    /* Calculate final score */
    result->score = calculate_risk_score(total_points);

    /* Release allocated memory */
    g_free(lower_message);
}