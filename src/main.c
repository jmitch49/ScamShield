
#include <gtk/gtk.h>
#include <stdio.h>
#include "scam_detector.h"
#include "risk_score.h"

/*
 * ScamShield - Main Application
 * First milestone: Create the graphical interface.
 */

/* Called when the user clicks the Analyze button */

static void analyze_clicked(GtkButton *button, gpointer user_data)
{
    (void)button;

    GtkWidget *window = GTK_WIDGET(user_data);

    GtkWidget *text_view =
        GTK_WIDGET(g_object_get_data(G_OBJECT(window), "text_view"));

    GtkWidget *status_label =
        GTK_WIDGET(g_object_get_data(G_OBJECT(window), "status_label"));

    GtkTextBuffer *buffer =
        gtk_text_view_get_buffer(GTK_TEXT_VIEW(text_view));

    GtkTextIter start, end;

    gtk_text_buffer_get_bounds(buffer, &start, &end);

    char *message = gtk_text_buffer_get_text(
        buffer, &start, &end, FALSE
    );

    if (message == NULL || message[0] == '\0')
    {
        gtk_label_set_text(
            GTK_LABEL(status_label),
            "Please enter a message before analyzing."
        );

        g_free(message);
        return;
    }

    /* Run scam detection */
    ScanResult result;

    analyze_message(message, &result);

    /* Get risk category */
    const char *level = get_risk_level(result.score);

    /* Build analysis report */
    GString *report = g_string_new(NULL);

    g_string_append_printf(
        report,
        "ANALYSIS COMPLETE\n\nRisk Score: %d/100\nRisk Level: %s\n\n",
        result.score,
        level
    );

    if (result.finding_count == 0)
    {
        g_string_append(
            report,
            "No suspicious phrases detected.\n"
        );
    }
    else
    {
        g_string_append(report, "Suspicious Indicators:\n");

        for (int i = 0; i < result.finding_count; i++)
        {
            g_string_append_printf(
                report,
                "- %s\n",
                result.findings[i]
            );
        }
    }

    /* Display report in application */
    gtk_label_set_text(
        GTK_LABEL(status_label),
        report->str
    );

    printf("%s\n", report->str);

    /* Clean up */
    g_string_free(report, TRUE);
    g_free(message);
}

/* Creates the main application window */
static void activate(GtkApplication *app, gpointer user_data)
{
    (void)user_data;
    GtkWidget *window;
    GtkWidget *main_box;
    GtkWidget *title_label;
    GtkWidget *description_label;
    GtkWidget *input_label;
    GtkWidget *text_view;
    GtkWidget *scrolled_window;
    GtkWidget *analyze_button;
    GtkWidget *status_label;

    /* Main window */
    window = gtk_application_window_new(app);

    gtk_window_set_title(GTK_WINDOW(window), "ScamShield");
    gtk_window_set_default_size(GTK_WINDOW(window), 800, 600);

    /* Main vertical layout */
    main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 15);

    gtk_widget_set_margin_top(main_box, 30);
    gtk_widget_set_margin_bottom(main_box, 30);
    gtk_widget_set_margin_start(main_box, 35);
    gtk_widget_set_margin_end(main_box, 35);

    gtk_window_set_child(GTK_WINDOW(window), main_box);

    /* Application title */
    title_label = gtk_label_new(NULL);

    gtk_label_set_markup(
        GTK_LABEL(title_label),
        "<span size='xx-large' weight='bold'>ScamShield</span>"
    );

    gtk_box_append(GTK_BOX(main_box), title_label);

    /* Description */
    description_label = gtk_label_new(
        "Your first line of defense against online scams."
    );

    gtk_box_append(GTK_BOX(main_box), description_label);

    /* Input section */
    input_label = gtk_label_new(
        "Paste a suspicious email or text message below:"
    );

    gtk_widget_set_halign(input_label, GTK_ALIGN_START);

    gtk_box_append(GTK_BOX(main_box), input_label);

    /* Text input area */
    text_view = gtk_text_view_new();

    gtk_text_view_set_wrap_mode(
        GTK_TEXT_VIEW(text_view),
        GTK_WRAP_WORD_CHAR
    );

    gtk_widget_set_vexpand(text_view, TRUE);

    /* Scrollable text area */
    scrolled_window = gtk_scrolled_window_new();

    gtk_scrolled_window_set_child(
        GTK_SCROLLED_WINDOW(scrolled_window),
        text_view
    );

    gtk_widget_set_vexpand(scrolled_window, TRUE);

    gtk_box_append(GTK_BOX(main_box), scrolled_window);

    /* Analyze button */
    analyze_button = gtk_button_new_with_label("Analyze Message");

    gtk_widget_set_halign(analyze_button, GTK_ALIGN_CENTER);

    gtk_box_append(GTK_BOX(main_box), analyze_button);

    /* Status message */
    status_label = gtk_label_new(
        "Ready to analyze suspicious messages."
    );

    gtk_label_set_wrap(GTK_LABEL(status_label), TRUE);

    gtk_box_append(GTK_BOX(main_box), status_label);

    /* Make widgets accessible to the button callback */
    g_object_set_data(
        G_OBJECT(window), "text_view", text_view
    );

    g_object_set_data(
        G_OBJECT(window), "status_label", status_label
    );

    /* Connect button to its callback */
    g_signal_connect(
        analyze_button,
        "clicked",
        G_CALLBACK(analyze_clicked),
        window
    );

    gtk_window_present(GTK_WINDOW(window));
}

/* Program entry point */
int main(int argc, char **argv)
{
    GtkApplication *app;

    int status;

    app = gtk_application_new(
        "com.scamshield.desktop",
        G_APPLICATION_FLAGS_NONE
    );

    g_signal_connect(
        app,
        "activate",
        G_CALLBACK(activate),
        NULL
    );

    status = g_application_run(
        G_APPLICATION(app),
        argc,
        argv
    );

    g_object_unref(app);

    return status;
}