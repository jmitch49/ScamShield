
#include "risk_score.h"

/* Keep risk scores between 0 and 100 */
int calculate_risk_score(int points)
{
    if (points < 0)
    {
        return 0;
    }

    if (points > 100)
    {
        return 100;
    }

    return points;
}

/* Convert numerical score into a risk category */
const char *get_risk_level(int score)
{
    if (score >= 70)
    {
        return "CRITICAL";
    }
    else if (score >= 45)
    {
        return "HIGH";
    }
    else if (score >= 20)
    {
        return "MEDIUM";
    }
    else
    {
        return "LOW";
    }
}