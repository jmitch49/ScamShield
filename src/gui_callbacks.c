
#include <gtk/gtk.h>
#include <stdio.h>
#include <glib/gstdio.h>

#include "gui.h"
#include "gui_callbacks.h"
#include "scam_detector.h"
#include "risk_score.h"
#include "ocr.h"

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

        /* Display extracted URLs */
    GString *urls = g_string_new(NULL);

    if (result.url_count == 0)
    {
        g_string_append(urls, "No URLs were detected.");
    }
    else
    {
        for (int i = 0; i < result.url_count; i++)
        {
            char *escaped_url = g_markup_escape_text(
                result.urls[i], -1
            );

            g_string_append_printf(
                urls,
                "• %s\n",
                escaped_url
            );

            g_free(escaped_url);
        }
    }

    gtk_label_set_markup(
        GTK_LABEL(widgets->urls_label),
        urls->str
    );

    g_string_free(urls, TRUE);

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

/* Handle a selected text file */
static void text_file_selected(GtkNativeDialog *dialog, int response, gpointer user_data)
{
    AppWidgets *widgets = (AppWidgets *)user_data;

    if (response == GTK_RESPONSE_ACCEPT)
    {
        GFile *file = gtk_file_chooser_get_file(
            GTK_FILE_CHOOSER(dialog)
        );

        if (file != NULL)
        {
            char *contents = NULL;
            gsize length = 0;
            GError *error = NULL;

            /* Read the selected file */
            if (g_file_load_contents(
                    file,
                    NULL,
                    &contents,
                    &length,
                    NULL,
                    &error))
            {
                GtkTextBuffer *buffer =
                    gtk_text_view_get_buffer(
                        GTK_TEXT_VIEW(widgets->text_view)
                    );

                /* Load file contents into the message box */
                gtk_text_buffer_set_text(
                    buffer,
                    contents,
                    (gint)length
                );

                gtk_label_set_text(
                    GTK_LABEL(widgets->status_label),
                    "File loaded! Click Analyze Message to scan it."
                );

                g_free(contents);
            }
            else
            {
                gtk_label_set_text(
                    GTK_LABEL(widgets->status_label),
                    error->message
                );

                g_clear_error(&error);
            }

            g_object_unref(file);
        }
    }

    gtk_native_dialog_destroy(dialog);
    g_object_unref(dialog);
}


/* Open a file picker for a text-based upload */
static void upload_text_file( GtkButton *button, gpointer user_data, const char *title, const char *filter_name,const char *pattern)
{
    AppWidgets *widgets = (AppWidgets *)user_data;

    GtkWindow *parent = GTK_WINDOW(
        gtk_widget_get_root(GTK_WIDGET(button))
    );

    GtkFileChooserNative *dialog =
        gtk_file_chooser_native_new(
            title,
            parent,
            GTK_FILE_CHOOSER_ACTION_OPEN,
            "_Open",
            "_Cancel"
        );

    /* Create a file filter */
    GtkFileFilter *filter = gtk_file_filter_new();

    gtk_file_filter_set_name(filter, filter_name);
    gtk_file_filter_add_pattern(filter, pattern);

    gtk_file_chooser_add_filter(
        GTK_FILE_CHOOSER(dialog),
        filter
    );

    g_object_unref(filter);

    gtk_label_set_text(
        GTK_LABEL(widgets->status_label),
        "Choose a file to upload."
    );

    g_signal_connect(
        dialog,
        "response",
        G_CALLBACK(text_file_selected),
        widgets
    );

    gtk_native_dialog_show(GTK_NATIVE_DIALOG(dialog));
}


/* Upload an email file */
void upload_email_clicked(GtkButton *button, gpointer user_data)
{
    upload_text_file(
        button,
        user_data,
        "Select an Email",
        "Email files (*.eml)",
        "*.eml"
    );
}


/* Upload an SMS text file */
void upload_sms_clicked(GtkButton *button, gpointer user_data)
{
    upload_text_file(
        button,
        user_data,
        "Select an SMS Message",
        "Text files (*.txt)",
        "*.txt"
    );
}

/* Handle a selected screenshot */
static void screenshot_file_selected(GtkNativeDialog *dialog, int response, gpointer user_data)
{
    AppWidgets *widgets = (AppWidgets *)user_data;

    if (response == GTK_RESPONSE_ACCEPT)
    {
        GFile *file = gtk_file_chooser_get_file(
            GTK_FILE_CHOOSER(dialog)
        );

        if (file != NULL)
        {
            GError *error = NULL;

            /* Create screenshot upload directory if needed */
            if (g_mkdir_with_parents(
                    "uploads/screenshots", 0755) != 0)
            {
                gtk_label_set_text(
                    GTK_LABEL(widgets->status_label),
                    "Could not create screenshot upload directory."
                );
            }
            else
            {
                /* Get original filename */
                char *original_name = g_file_get_basename(file);

                /* Create a unique filename to avoid overwriting */
                char *saved_name = g_strdup_printf(
                    "%" G_GINT64_FORMAT "_%s",
                    g_get_real_time(),
                    original_name
                );

                char *destination_path = g_build_filename(
                    "uploads",
                    "screenshots",
                    saved_name,
                    NULL
                );

                GFile *destination =
                    g_file_new_for_path(destination_path);

                /* Copy screenshot into project uploads folder */
                if (g_file_copy(
                        file,
                        destination,
                        G_FILE_COPY_NONE,
                        NULL,
                        NULL,
                        NULL,
                        &error))
                {
                    /* Run OCR on the saved screenshot */
                    char *extracted_text =
                        extract_text_from_image(destination_path);

                    if (extracted_text != NULL &&
                        extracted_text[0] != '\0')
                    {
                        GtkTextBuffer *buffer =
                            gtk_text_view_get_buffer(
                                GTK_TEXT_VIEW(widgets->text_view)
                            );

                        /* Put extracted text into message input */
                        gtk_text_buffer_set_text(
                            buffer,
                            extracted_text,
                            -1
                        );

                        gtk_label_set_text(
                            GTK_LABEL(widgets->status_label),
                            "Screenshot uploaded! Text extracted. "
                            "Click Analyze Message to scan it."
                        );

                        g_free(extracted_text);
                    }
                    else
                    {
                        gtk_label_set_text(
                            GTK_LABEL(widgets->status_label),
                            "Screenshot saved, but no text could be extracted."
                        );

                        g_free(extracted_text);
                    }
                }
                else
                {
                    gtk_label_set_text(
                        GTK_LABEL(widgets->status_label),
                        error->message
                    );

                    g_clear_error(&error);
                }

                g_object_unref(destination);

                g_free(original_name);
                g_free(saved_name);
                g_free(destination_path);
            }

            g_object_unref(file);
        }
    }

    gtk_native_dialog_destroy(dialog);
    g_object_unref(dialog);
}


/* Open a file picker for screenshot uploads */
void upload_screenshot_clicked(
    GtkButton *button,
    gpointer user_data
)
{
    AppWidgets *widgets = (AppWidgets *)user_data;

    GtkWindow *parent = GTK_WINDOW(
        gtk_widget_get_root(GTK_WIDGET(button))
    );

    GtkFileChooserNative *dialog =
        gtk_file_chooser_native_new(
            "Select a Screenshot",
            parent,
            GTK_FILE_CHOOSER_ACTION_OPEN,
            "_Open",
            "_Cancel"
        );

    /* Allow PNG and JPG images */
    GtkFileFilter *filter = gtk_file_filter_new();

    gtk_file_filter_set_name(
        filter,
        "Image files (*.png, *.jpg, *.jpeg)"
    );

    gtk_file_filter_add_pattern(filter, "*.png");
    gtk_file_filter_add_pattern(filter, "*.PNG");
    gtk_file_filter_add_pattern(filter, "*.jpg");
    gtk_file_filter_add_pattern(filter, "*.JPG");
    gtk_file_filter_add_pattern(filter, "*.jpeg");
    gtk_file_filter_add_pattern(filter, "*.JPEG");

    gtk_file_chooser_add_filter(
        GTK_FILE_CHOOSER(dialog),
        filter
    );

    g_object_unref(filter);

    gtk_label_set_text(
        GTK_LABEL(widgets->status_label),
        "Choose a screenshot to upload."
    );

    g_signal_connect(
        dialog,
        "response",
        G_CALLBACK(screenshot_file_selected),
        widgets
    );

    gtk_native_dialog_show(GTK_NATIVE_DIALOG(dialog));
}

