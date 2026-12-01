
#include <gtk/gtk.h>
#include <stdio.h>

#include "gui.h"
#include "gui_callbacks.h"
#include "scam_detector.h"
#include "risk_score.h"

/* Handles Analyze button clicks */
void analyze_clicked(GtkButton *button, gpointer user_data)
{
    (void)button;

    AppWidgets *widgets = (AppWidgets *)user_data;

    GtkTextBuffer *buffer =
        gtk_text_view_get_buffer(GTK_TEXT_VIEW(widgets->text_view));

    GtkTextIter start, end;

    gtk_text_buffer_get_bounds(buffer, &start, &end);

    char *message = gtk_text_buffer_get_text(
        buffer, &start, &end, FALSE
    );

    /* Check for empty input */
    if (message == NULL || message[0] == '\0')
    {
        gtk_label_set_text(
            GTK_LABEL(widgets->status_label),
            "Please enter a message before analyzing."
        );

        gtk_widget_set_visible(widgets->result_box, FALSE);

        g_free(message);
        return;
    }

    gtk_label_set_text(GTK_LABEL(widgets->status_label), "");

    /* Run detection engine */
    ScanResult result;
    analyze_message(message, &result);

    const char *level = get_risk_level(result.score);

    const char *risk_class;
    const char *recommendation;

    /* Determine risk appearance and recommendations */
    if (result.score >= 70)
    {
        risk_class = "risk-critical";

        recommendation =
            "Do not respond or click any links. "
            "Never provide passwords, verification codes, "
            "or financial information. Verify the sender "
            "through an official channel.";
    }
    else if (result.score >= 45)
    {
        risk_class = "risk-high";

        recommendation =
            "Be cautious with this message. Avoid clicking "
            "links or sharing sensitive information. "
            "Verify the request independently.";
    }
    else if (result.score >= 20)
    {
        risk_class = "risk-medium";

        recommendation =
            "Review this message carefully. Check the sender "
            "and verify unusual requests before responding.";
    }
    else
    {
        risk_class = "risk-low";

        recommendation =
            "No major warning signs were detected by the "
            "current checks. Continue using normal caution.";
    }

    /* Update score */
    char score_text[32];

    snprintf(
        score_text,
        sizeof(score_text),
        "%d/100",
        result.score
    );

    gtk_label_set_text(
        GTK_LABEL(widgets->score_label),
        score_text
    );

    /* Update risk category */
    gtk_label_set_text(
        GTK_LABEL(widgets->level_label),
        level
    );

    gtk_widget_remove_css_class(widgets->level_label, "risk-low");
    gtk_widget_remove_css_class(widgets->level_label, "risk-medium");
    gtk_widget_remove_css_class(widgets->level_label, "risk-high");
    gtk_widget_remove_css_class(widgets->level_label, "risk-critical");

    gtk_widget_add_css_class(
        widgets->level_label, risk_class
    );

    /* Update progress bar */
    gtk_progress_bar_set_fraction(
        GTK_PROGRESS_BAR(widgets->progress_bar),
        result.score / 100.0
    );

    gtk_widget_remove_css_class(widgets->progress_bar, "risk-low");
    gtk_widget_remove_css_class(widgets->progress_bar, "risk-medium");
    gtk_widget_remove_css_class(widgets->progress_bar, "risk-high");
    gtk_widget_remove_css_class(widgets->progress_bar, "risk-critical");

    gtk_widget_add_css_class(
        widgets->progress_bar, risk_class
    );

    /* Build suspicious indicators */
    GString *findings = g_string_new(NULL);

    if (result.finding_count == 0)
    {
        g_string_append(
            findings,
            "No suspicious phrases were detected."
        );
    }
    else //I need to figure out what prints this so I can get the colors to mathc up...
    {
        for (int i = 0; i < result.finding_count; i++)
        {
            char *escaped = g_markup_escape_text(
                result.findings[i], -1
            );

            g_string_append_printf(
                findings,
                "  !  %s\n",
                escaped
            );

            g_free(escaped);
        }
    }

    gtk_label_set_markup(
        GTK_LABEL(widgets->findings_label),
        findings->str
    );

    /* Update safety recommendations */
    gtk_label_set_text(
        GTK_LABEL(widgets->recommendation_label),
        recommendation
    );

    /* Show results */
    gtk_widget_set_visible(widgets->result_box, TRUE);

    /* Clean up */
    g_string_free(findings, TRUE);
    g_free(message);
}
