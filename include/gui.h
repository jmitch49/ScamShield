
#ifndef GUI_H
#define GUI_H

#include <gtk/gtk.h>

/* Holds references to the widgets used by ScamShield */
typedef struct
{
    GtkWidget *text_view;
    GtkWidget *status_label;

    GtkWidget *result_box;
    GtkWidget *score_label;
    GtkWidget *level_label;
    GtkWidget *progress_bar;

    GtkWidget *findings_label;
    GtkWidget *urls_label;
    GtkWidget *recommendation_label;

} AppWidgets;

/* Creates the main application window */
GtkWidget *create_main_window(GtkApplication *app);

#endif
