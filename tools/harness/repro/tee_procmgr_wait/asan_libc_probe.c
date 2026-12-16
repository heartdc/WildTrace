/* Negative control: ASan does not see an access made inside libc.
 *
 * free(node) poisons the heap block, then pthread_mutex_unlock(&node->lk)
 * accesses the mutex inside glibc (not instrumented) -> no ASan report.
 * That is why build.sh routes unlock through the probe in shim.h
 * (wt_pthread_mutex_unlock performs one instrumented read of the same word
 * before calling the real unlock).
 *
 *   cc -g -O1 -fsanitize=address asan_libc_probe.c -o probe -lpthread && ./probe
 *   -> prints "unlocked (no report)", exit 0
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct node { pthread_mutex_t lk; int x; };

int main(void)
{
    struct node *n = malloc(sizeof(*n));
    memset(n, 0, sizeof(*n));
    pthread_mutex_init(&n->lk, NULL);
    pthread_mutex_lock(&n->lk);
    free(n);
    printf("after free, unlocking...\n");
    fflush(stdout);
    pthread_mutex_unlock(&n->lk);
    printf("unlocked (no report)\n");
    return 0;
}
