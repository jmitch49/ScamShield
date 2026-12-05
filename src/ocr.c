#include <tesseract/capi.h>
#include <leptonica/allheaders.h>
#include <stdlib.h>
#include <glib.h>

#include "ocr.h"

/* Extract text from an image using Tesseract */
char *extract_text_from_image(const char *image_path)
{
    if (image_path == NULL)
    {
        return NULL;
    }

    TessBaseAPI *api = TessBaseAPICreate();

    if (api == NULL)
    {
        return NULL;
    }

    if (TessBaseAPIInit3(api, NULL, "eng") != 0)
    {
        TessBaseAPIEnd(api);
        TessBaseAPIDelete(api);
        return NULL;
    }

    PIX *image = pixRead(image_path);

    if (image == NULL)
    {
        TessBaseAPIEnd(api);
        TessBaseAPIDelete(api);
        return NULL;
    }

    TessBaseAPISetImage2(api, image);

    char *tesseract_text = TessBaseAPIGetUTF8Text(api);

    /* Make a copy that the application can safely free */
    char *text = NULL;

    if (tesseract_text != NULL)
    {
        text = g_strdup(tesseract_text);
        TessDeleteText(tesseract_text);
    }

    pixDestroy(&image);

    TessBaseAPIEnd(api);
    TessBaseAPIDelete(api);

    return text;
}
/* Extract text from an image using Tesseract */
// char *extract_text_from_image(const char *image_path)
// {
//     if (image_path == NULL)
//     {
//         return NULL;
//     }

//     TessBaseAPI *api = TessBaseAPICreate();

//     if (api == NULL)
//     {
//         return NULL;
//     }

//     if (TessBaseAPIInit3(api, NULL, "eng") != 0)
//     {
//         TessBaseAPIEnd(api);
//         TessBaseAPIDelete(api);
//         return NULL;
//     }

//     PIX *image = pixRead(image_path);

//     if (image == NULL)
//     {
//         TessBaseAPIEnd(api);
//         TessBaseAPIDelete(api);
//         return NULL;
//     }

//     TessBaseAPISetImage2(api, image);

//     char *text = TessBaseAPIGetUTF8Text(api);

//     pixDestroy(&image);

//     TessBaseAPIEnd(api);
//     TessBaseAPIDelete(api);

//     return text;
// }

