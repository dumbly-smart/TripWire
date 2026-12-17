#include <stdio.h>

#include "trace_output.h"

int main(int argc, char **argv)
{
    FILE *stream;

    if (argc != 2)
        return 2;
    stream = open_trace_output(argv[1]);
    if (!stream) {
        perror("open_trace_output");
        return 1;
    }
    if (fputs("trace\n", stream) == EOF || fclose(stream) == EOF)
        return 2;
    return 0;
}
