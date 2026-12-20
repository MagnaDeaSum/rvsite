/* hello.c -- C sample source, really compiled by gcc / MinGW into the ELF / PE samples below */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int score(const int *v, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += v[i] * 2;
    return s;
}

int main(int argc, char **argv) {
    int v[5] = {3, 1, 4, 1, 5};
    char *msg = malloc(64);
    strcpy(msg, "rvsite-c-sample");
    printf("%s argc=%d score=%d\n", msg, argc, score(v, 5));
    free(msg);
    return 0;
}
