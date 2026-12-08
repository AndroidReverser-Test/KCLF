/* Cooperative, bounded target for the ordinary linker compatibility test. */
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    void *self = dlopen(NULL, RTLD_NOW);
    if (!self) return 1;
    dlclose(self);
    printf("ready=%d\n", getpid());
    fflush(stdout);
    const struct timespec delay = {.tv_nsec = 10000000};
    for (unsigned i = 0; i < 12000; i++) {
        (void)getpid();
        nanosleep(&delay, NULL);
    }
    return 0;
}
