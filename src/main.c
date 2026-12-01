
#include <gtk/gtk.h>

#include "gui.h"

/* Called when the application starts */
static void activate(GtkApplication *app, gpointer user_data)
{
    (void)user_data;

    GtkWidget *window = create_main_window(app);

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