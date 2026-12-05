
CC = gcc

CFLAGS = -Wall -Wextra -g -Iinclude $(shell pkg-config --cflags gtk4 tesseract lept)

LIBS = $(shell pkg-config --libs gtk4 tesseract lept)

TARGET = scamshield

SOURCES = src/main.c \
          src/gui.c \
          src/gui_callbacks.c \
          src/scam_detector.c \
          src/risk_score.c \
          src/ocr.c

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET) $(LIBS)

clean:
	rm -f $(TARGET)