#include "args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool maui_args_parse(maui_args_t *a, int argc, char **argv)
{
    *a = (maui_args_t){
        .cidr = "0.0.0.0/0", .ports = "80", .max_conn = 512, .path = "/"};

    for (int i = 1; i < argc; i++)
    {
        const char *val = i + 1 < argc ? argv[i + 1] : NULL;

        if (strcmp(argv[i], "--cidr") == 0 && val)
        {
            a->cidr = argv[++i];
        }
        else if (strcmp(argv[i], "--ports") == 0 && val)
        {
            a->ports = argv[++i];
        }
        else if (strcmp(argv[i], "--maxconn") == 0 && val)
        {
            a->max_conn = (size_t)strtoul(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--path") == 0 && val)
        {
            a->path = argv[++i];
        }
        else if (strcmp(argv[i], "--pat") == 0 && val)
        {
            a->pat = argv[++i];
        }
        else
        {
            fprintf(stderr,
                    "usage: %s --cidr <cidr> --ports <ports> --maxconn <n> "
                    "[--path <path>] [--pat <regex>]\n",
                    argv[0]);
            return false;
        }
    }
    return true;
}
