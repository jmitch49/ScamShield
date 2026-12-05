
#ifndef GUI_CALLBACKS_H
#define GUI_CALLBACKS_H

#include "gui.h"

/* Handles Analyze button clicks */
void analyze_clicked(GtkButton *button, gpointer user_data);
void upload_email_clicked(GtkButton *button, gpointer user_data);
void upload_sms_clicked(GtkButton *button, gpointer user_data);
void upload_screenshot_clicked(GtkButton *button, gpointer user_data);

#endif
