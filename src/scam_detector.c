
#include <stdio.h>
#include <string.h>
#include <glib.h>
#include <gio/gio.h>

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
    },

    {
        "account is at risk",
        "Claims that the recipient's account is at risk.",
        15
    },
    {
        "terminate your account",
        "Threatens to terminate the recipient's account.",
        20
    },
    {
        "re-verify",
        "Requests account re-verification.",
        15
    },
    {
        "failure to verify",
        "Threatens consequences for failing to verify information.",
        15
    },
    {
        "closure of your account",
        "Threatens account closure.",
        15
    },
    {
        "24 hours",
        "Uses a time-limited deadline to pressure the recipient.",
        10
    },
    {
        "copy and paste the url",
        "Instructs the recipient to manually visit a provided URL.",
        10
    },
    {
        "lose all of my files",
        "Threatens loss of personal files.",
        15
    },
    {
        "click the link",
        "Encourages clicking an embedded link.",
        10
    },
    {
        "suspicious activity",
        "Scares the recipent with mentions of suspicious activity.",
        15
    },
    {
        "you've won! Just enter your details",
        "Tricks the recipient with mentions of a potential win.",
        20
    }
};

#define RULE_COUNT (sizeof(rules) / sizeof(rules[0]))

/* Add a finding without exceeding the findings array */
static void add_finding(ScanResult *result, const char *finding)
{
    if (result->finding_count < MAX_FINDINGS)
    {
        snprintf(
            result->findings[result->finding_count],
            MAX_FINDING_LENGTH,
            "%s",
            finding
        );

        result->finding_count++;
    }
}

/* Remove punctuation that commonly follows a URL in a message */
static void trim_url_punctuation(char *url)
{
    size_t length = strlen(url);

    while (length > 0)
    {
        char last = url[length - 1];

        if (last == '.' || last == ',' || last == '!' ||
            last == '?' || last == ';' || last == ':' ||
            last == ')' || last == ']' || last == '}')
        {
            url[length - 1] = '\0';
            length--;
        }
        else
        {
            break;
        }
    }
}

/* Extract URLs and check for suspicious URL characteristics */
static void analyze_urls(
    const char *message,
    ScanResult *result,
    int *total_points
)
{
    GError *error = NULL;

    GRegex *regex = g_regex_new(
        "(https?://|www\\.)[^[:space:]<>\"']+|\\b[a-z0-9-]+\\.(com|net|org|edu|gov|ly|io|co)(/[^[:space:]<>\"']*)?", //"(https?://|www\\.)[^[:space:]<>\"']+"
        G_REGEX_CASELESS,
        0,
        &error
    );

    if (regex == NULL)
    {
        g_clear_error(&error);
        return;
    }

    GMatchInfo *match_info = NULL;

    g_regex_match(regex, message, 0, &match_info);

    while (g_match_info_matches(match_info))
    {
        char *url = g_match_info_fetch(match_info, 0);

        if (url != NULL)
        {
            trim_url_punctuation(url);

            if (url[0] != '\0' && result->url_count < MAX_URLS)
            {
                g_strlcpy(
                    result->urls[result->url_count],
                    url,
                    MAX_URL_LENGTH
                );

                result->url_count++;

                /* Only analyze URLs that include a scheme */
                if (g_ascii_strncasecmp(url, "http://", 7) == 0 ||
                    g_ascii_strncasecmp(url, "https://", 8) == 0)
                {
                    GUri *uri = g_uri_parse(url, G_URI_FLAGS_NONE, &error);

                    if (uri != NULL)
                    {
                        const char *scheme = g_uri_get_scheme(uri);
                        const char *host = g_uri_get_host(uri);
                        const char *userinfo = g_uri_get_userinfo(uri);

                        /* HTTP does not encrypt the connection */
                        if (g_ascii_strcasecmp(scheme, "http") == 0)
                        {
                            *total_points += 10;
                            add_finding(
                                result,
                                "URL uses HTTP instead of HTTPS."
                            );
                        }

                        /* Check whether the host is an IP address */
                        if (host != NULL)
                        {
                            GInetAddress *address =
                                g_inet_address_new_from_string(host);

                            if (address != NULL)
                            {
                                *total_points += 20;
                                add_finding(
                                    result,
                                    "URL uses an IP address instead of a domain name."
                                );

                                g_object_unref(address);
                            }
                        }

                        /* Check for username information before the host */
                        if (userinfo != NULL)
                        {
                            *total_points += 20;
                            add_finding(
                                result,
                                "URL contains user information before the host."
                            );
                        }

                        g_uri_unref(uri);
                    }

                    g_clear_error(&error);
                }
            }

            g_free(url);
        }

        if (!g_match_info_next(match_info, &error))
        {
            g_clear_error(&error);
            break;
        }
    }

    g_match_info_free(match_info);
    g_regex_unref(regex);
}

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
    result->url_count = 0;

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

    /* Extract and analyze URLs */
    analyze_urls(lower_message, result, &total_points);

    /* Calculate final score */
    result->score = calculate_risk_score(total_points);

    /* Release allocated memory */
    g_free(lower_message);
}