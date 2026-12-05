
#include <gtk/gtk.h>

#include "gui.h"
#include "gui_callbacks.h"

/* Color ideas */
/* 
High-Voltage Neon Cyber

• Acid Green (#15FD00) — Bright primary accent for highlights, buttons, or glowing edges.
• Electric Cyan (#00DFFF) — Secondary neon highlight for links, HUD elements, or gradients.
• Deep Indigo (#3A00F9) — Adds depth and retro-cyber contrast when mixed into shadows or accents.
• Carbon Dark (#242424) — Dark background base that keeps bright neons readable and sharp.
• Cool Silver (#BBBBBB) — Neutral text or secondary UI framing without harsh pure white.

Electric Neon vibes from Coolors
    -White (#FFFFFF) — For text and icons, ensuring readability against dark backgrounds.
    -Graphite Gray (#333333) — A dark, neutral background that allows neon colors to pop.
    -Neon Blue (#0064FF) — A bright, electric blue for buttons, links, and highlights.
    -Turquoise (#65D7C0) — A vibrant turquoise for secondary accents and hover states.
    -Purple (#934DFC) — A rich purple for additional accent elements and gradients.
*/


/* Main color palette */
#define COLOR_BACKGROUND       "#333333" //"#f1f4f8" 
#define COLOR_HEADER           "#65D7C0" //"#183b35"
#define COLOR_HEADER_SUBTITLE  "#FFFFFF" //"#c5ddd3"
#define COLOR_CARD             "#934DFC"//"#232223" //"#ffffff"
#define COLOR_TEXT             "#FFFFFF" //"#243746"
#define COLOR_DESCRIPTION      "#FFFFFF" //"#64748b"

/* Button colors */
#define COLOR_BUTTON           "#0064FF" //"#2563eb"
#define COLOR_BUTTON_HOVER     "#65D7C0" //"#1d4ed8"
#define COLOR_BUTTON_TEXT      "#FFFFFF" //"#ffffff"

/* Risk colors */
#define COLOR_LOW              "#2e7d32"
#define COLOR_MEDIUM           "#eab308"
#define COLOR_HIGH              "#f97316"
#define COLOR_CRITICAL          "#dc2626"

/* Progress bar colors */
#define COLOR_TROUGH            "#333333" //"#e2e8f0"
#define COLOR_PROGRESS          "#0064FF" //"#2563eb"

/* Load the application's CSS styling */
static void load_css(void)
{
    GtkCssProvider *provider = gtk_css_provider_new();

    const char *css =
        "window { background-color: "COLOR_BACKGROUND"; }"

        ".header {"
        " background-color: "COLOR_HEADER";"
        " padding: 22px;"
        " border-radius: 14px;"
        "}"

        ".header-title {"
        " color: "COLOR_CARD";"
        " font-size: 27px;"
        " font-weight: bold;"
        "}"

        ".header-subtitle {"
        " color: "COLOR_HEADER_SUBTITLE";"
        " font-size: 13px;"
        "}"

        ".card {"
        " background-color: "COLOR_CARD";"
        " border-radius: 14px;"
        " padding: 20px;"
        "}"

        ".section-title {"
        " color: "COLOR_TEXT";"
        " font-size: 17px;"
        " font-weight: bold;"
        "}"

        ".description {"
        " color: "COLOR_DESCRIPTION";"
        " font-size: 13px;"
        "}"

        "textview {"
        " background-color: "COLOR_BACKGROUND";"
        " color: "COLOR_TEXT";"
        " padding: 12px;"
        "}"

        "button.primary-button {"
        " background: "COLOR_BUTTON";"
        " background-color: "COLOR_BUTTON";"
        " color: "COLOR_BUTTON_TEXT";"
        " font-weight: bold;"
        " padding: 12px 24px;"
        " border-radius: 9px;"
        " border: none;"
        " box-shadow: none;"
        "}"

        "button.primary-button:hover {"
        " background: "COLOR_BUTTON_HOVER";"
        " background-color: "COLOR_BUTTON_HOVER";"
        "}"

        "button.primary-button label {"
        " color: "COLOR_BUTTON_TEXT";"
        "}"

        ".result-score {"
        " color: "COLOR_HEADER";"
        " font-size: 34px;"
        " font-weight: bold;"
        "}"

        ".risk-low { color: "COLOR_LOW"; }"
        ".risk-medium { color: "COLOR_MEDIUM"; }"
        ".risk-high { color: "COLOR_HIGH"; }"
        ".risk-critical { color: "COLOR_CRITICAL"; }"

        "progressbar trough {"
        " background-color: "COLOR_TROUGH";"
        " min-height: 12px;"
        " border-radius: 8px;"
        "}"

        "progressbar progress {"
        " background-color: "COLOR_PROGRESS";"
        " border-radius: 8px;"
        "}"

        ".normal-text {"
        " color: "COLOR_TEXT";"
        "}"

        "progressbar.risk-low progress { background-color: "COLOR_LOW"; }"
        "progressbar.risk-medium progress { background-color: "COLOR_MEDIUM"; }"
        "progressbar.risk-high progress { background-color: "COLOR_HIGH"; }"
        "progressbar.risk-critical progress { background-color: "COLOR_CRITICAL"; }";

    gtk_css_provider_load_from_data(provider, css, -1);

    gtk_style_context_add_provider_for_display(
        gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION
    );

    g_object_unref(provider);
}

/* Create the main application window */
GtkWidget *create_main_window(GtkApplication *app)
{
    GtkWidget *window;
    GtkWidget *main_box;
    GtkWidget *scrolled_window;
    GtkWidget *header;
    GtkWidget *title_label;
    GtkWidget *subtitle_label;
    GtkWidget *input_card;
    GtkWidget *input_title;
    GtkWidget *input_description;
    GtkWidget *input_scroll;
    GtkWidget *analyze_button;
    GtkWidget *upload_button;
    GtkWidget *sms_button;
    GtkWidget *screenshot_button;
    GtkWidget *result_card;
    GtkWidget *result_heading;
    GtkWidget *score_box;
    GtkWidget *score_column;
    GtkWidget *score_heading;
    GtkWidget *level_column;
    GtkWidget *level_heading;
    GtkWidget *findings_title;
    GtkWidget *urls_title;
    GtkWidget *recommendation_title;

    /* Allocate shared widget references */
    AppWidgets *widgets = g_new0(AppWidgets, 1);

    load_css();

    /* Main window */
    window = gtk_application_window_new(app);

    gtk_window_set_title(GTK_WINDOW(window), "ScamShield");
    gtk_window_set_default_size(GTK_WINDOW(window), 1100, 850); //og 850, 850

    /* Main layout */
    main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);

    gtk_widget_set_margin_top(main_box, 25);
    gtk_widget_set_margin_bottom(main_box, 25);
    gtk_widget_set_margin_start(main_box, 30);
    gtk_widget_set_margin_end(main_box, 30);


    /* Scrolling */
    scrolled_window = gtk_scrolled_window_new();

    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(scrolled_window),
        GTK_POLICY_NEVER,
        GTK_POLICY_AUTOMATIC
    );

    gtk_scrolled_window_set_child(
        GTK_SCROLLED_WINDOW(scrolled_window),
        main_box
    );

    gtk_window_set_child(GTK_WINDOW(window), scrolled_window);

    // gtk_window_set_child(GTK_WINDOW(window), main_box);

    /* Header */
    header = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_add_css_class(header, "header");

    title_label = gtk_label_new("SCAMSHIELD");
    gtk_widget_add_css_class(title_label, "header-title");
    gtk_widget_set_halign(title_label, GTK_ALIGN_START);

    subtitle_label = gtk_label_new(
        "Your first line of defense against online scams."
    );

    gtk_widget_add_css_class(subtitle_label, "header-subtitle");
    gtk_widget_set_halign(subtitle_label, GTK_ALIGN_START);

    gtk_box_append(GTK_BOX(header), title_label);
    gtk_box_append(GTK_BOX(header), subtitle_label);
    gtk_box_append(GTK_BOX(main_box), header);

    /* Input card */
    input_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_add_css_class(input_card, "card");

    input_title = gtk_label_new("Analyze a Message");
    gtk_widget_add_css_class(input_title, "section-title");
    gtk_widget_set_halign(input_title, GTK_ALIGN_START);

    input_description = gtk_label_new(
        "Paste a suspicious email or text message below."
    );

    gtk_widget_add_css_class(input_description, "description");
    gtk_widget_set_halign(input_description, GTK_ALIGN_START);

    /* Message input */
    widgets->text_view = gtk_text_view_new();

    gtk_text_view_set_wrap_mode(
        GTK_TEXT_VIEW(widgets->text_view),
        GTK_WRAP_WORD_CHAR
    );

    gtk_text_view_set_top_margin(
        GTK_TEXT_VIEW(widgets->text_view), 10
    );

    gtk_text_view_set_bottom_margin(
        GTK_TEXT_VIEW(widgets->text_view), 10
    );

    gtk_text_view_set_left_margin(
        GTK_TEXT_VIEW(widgets->text_view), 10
    );

    gtk_text_view_set_right_margin(
        GTK_TEXT_VIEW(widgets->text_view), 10
    );

    input_scroll = gtk_scrolled_window_new();

    gtk_widget_set_size_request(input_scroll, -1, 160);

    gtk_scrolled_window_set_child(
        GTK_SCROLLED_WINDOW(input_scroll),
        widgets->text_view
    );

    widgets->status_label = gtk_label_new("");
    gtk_widget_set_halign(widgets->status_label, GTK_ALIGN_START);

    /* Email upload button */
    upload_button = gtk_button_new_with_label("Upload Email (.eml)");

    // gtk_widget_set_halign(upload_button, GTK_ALIGN_START);
    gtk_widget_add_css_class(
        upload_button, "primary-button"
    );

    /* SMS upload button */
    sms_button = gtk_button_new_with_label("Upload SMS (.txt)");

    // gtk_widget_set_halign(sms_button, GTK_ALIGN_START);
    gtk_widget_add_css_class(
        sms_button, "primary-button"
    );

    screenshot_button = gtk_button_new_with_label( "Upload Screenshot (.png, .jpg)");
   
    gtk_widget_add_css_class(
        screenshot_button, "primary-button"
    );

    
    /* Analyze button */
    analyze_button = gtk_button_new_with_label("Analyze Message");

    gtk_widget_add_css_class(
        analyze_button, "primary-button"
    );

    gtk_widget_set_halign(analyze_button, GTK_ALIGN_FILL);

    gtk_box_append(GTK_BOX(input_card), input_title);
    gtk_box_append(GTK_BOX(input_card), input_description);
    gtk_box_append(GTK_BOX(input_card), input_scroll);
    gtk_box_append(GTK_BOX(input_card), widgets->status_label);
    gtk_box_append(GTK_BOX(input_card), upload_button);
    gtk_box_append(GTK_BOX(input_card), sms_button);
    gtk_box_append(GTK_BOX(input_card), screenshot_button);
    gtk_box_append(GTK_BOX(input_card), analyze_button);

    gtk_box_append(GTK_BOX(main_box), input_card);

    /* Results card */
    result_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_add_css_class(result_card, "card");

    result_heading = gtk_label_new("Analysis Results");
    gtk_widget_add_css_class(result_heading, "section-title");
    gtk_widget_set_halign(result_heading, GTK_ALIGN_START);

    /* Score and risk category */
    score_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 20);

    score_column = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);

    score_heading = gtk_label_new("RISK SCORE");
    gtk_widget_add_css_class(score_heading, "description");
    gtk_widget_set_halign(score_heading, GTK_ALIGN_START);

    widgets->score_label = gtk_label_new("--/100");
    gtk_widget_add_css_class(widgets->score_label, "result-score");
    gtk_widget_set_halign(widgets->score_label, GTK_ALIGN_START);

    gtk_box_append(GTK_BOX(score_column), score_heading);
    gtk_box_append(GTK_BOX(score_column), widgets->score_label);

    level_column = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);

    level_heading = gtk_label_new("RISK LEVEL");
    gtk_widget_add_css_class(level_heading, "description");
    gtk_widget_set_halign(level_heading, GTK_ALIGN_START);

    widgets->level_label = gtk_label_new("WAITING");
    gtk_widget_add_css_class(widgets->level_label, "section-title");
    gtk_widget_set_halign(widgets->level_label, GTK_ALIGN_START);

    gtk_box_append(GTK_BOX(level_column), level_heading);
    gtk_box_append(GTK_BOX(level_column), widgets->level_label);

    gtk_box_append(GTK_BOX(score_box), score_column);
    gtk_box_append(GTK_BOX(score_box), level_column);

    /* Risk progress bar */
    widgets->progress_bar = gtk_progress_bar_new();

    gtk_progress_bar_set_fraction(
        GTK_PROGRESS_BAR(widgets->progress_bar), 0.0
    );

    gtk_widget_set_size_request(
        widgets->progress_bar, -1, 12
    );

    /* Findings */
    findings_title = gtk_label_new("Suspicious Indicators");
    gtk_widget_add_css_class(findings_title, "section-title");
    gtk_widget_set_halign(findings_title, GTK_ALIGN_START);

    widgets->findings_label = gtk_label_new(
        "Your analysis findings will appear here."
    );

    gtk_label_set_wrap(GTK_LABEL(widgets->findings_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(widgets->findings_label), 0);

    gtk_widget_add_css_class(
        widgets->findings_label, "normal-text"
    );

    /* Extracted URLs */
    urls_title = gtk_label_new("Extracted URLs");
    gtk_widget_add_css_class(urls_title, "section-title");
    gtk_widget_set_halign(urls_title, GTK_ALIGN_START);

    widgets->urls_label = gtk_label_new(
        "No URLs have been detected."
    );

    gtk_label_set_wrap(GTK_LABEL(widgets->urls_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(widgets->urls_label), 0);

    gtk_widget_add_css_class(
        widgets->urls_label, "normal-text"
    );

    /* Recommendations */
    recommendation_title = gtk_label_new(
        "Safety Recommendations"
    );

    gtk_widget_add_css_class(
        recommendation_title, "section-title"
    );

    gtk_widget_set_halign(
        recommendation_title, GTK_ALIGN_START
    );

    widgets->recommendation_label = gtk_label_new(
        "Recommendations will appear here."
    );

    gtk_label_set_wrap(
        GTK_LABEL(widgets->recommendation_label), TRUE
    );

    gtk_label_set_xalign(
        GTK_LABEL(widgets->recommendation_label), 0
    );


    gtk_widget_add_css_class(
        widgets->recommendation_label, "normal-text"
    );

    /* Assemble results card */
    gtk_box_append(GTK_BOX(result_card), result_heading);
    gtk_box_append(GTK_BOX(result_card), score_box);
    gtk_box_append(GTK_BOX(result_card), widgets->progress_bar);
    gtk_box_append(GTK_BOX(result_card), findings_title);
    gtk_box_append(GTK_BOX(result_card), widgets->findings_label);
    gtk_box_append(GTK_BOX(result_card), urls_title);
    gtk_box_append(GTK_BOX(result_card), widgets->urls_label);
    gtk_box_append(GTK_BOX(result_card), recommendation_title);
    gtk_box_append(GTK_BOX(result_card), widgets->recommendation_label);

    gtk_box_append(GTK_BOX(main_box), result_card);

    /* Store result card reference */
    widgets->result_box = result_card;

    /* Hide results until analysis */
    gtk_widget_set_visible(widgets->result_box, FALSE);

    /* Keep widget structure alive as long as the window exists */
    g_object_set_data_full(
        G_OBJECT(window),
        "app-widgets",
        widgets,
        g_free
    );

    /* Connect Analyze button to callback */
    g_signal_connect(
        analyze_button,
        "clicked",
        G_CALLBACK(analyze_clicked),
        widgets
    );

    /* Connect email upload button */
    g_signal_connect(
        upload_button,
        "clicked",
        G_CALLBACK(upload_email_clicked),
        widgets
    );

   /* Connect SMS upload button */
    g_signal_connect(
        sms_button,
        "clicked",
        G_CALLBACK(upload_sms_clicked),
        widgets
    );

    /* Connect screenshot upload button */
    g_signal_connect(
        screenshot_button,
        "clicked",
        G_CALLBACK(upload_screenshot_clicked),
        widgets
    );

    return window;
}
