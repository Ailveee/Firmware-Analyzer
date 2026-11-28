/* Deep-tier positive control: a deliberately unsafe toy network daemon. Never run it; it is only analyzed. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    char buf[64], line[256];
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(8080);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 1);
    int c = accept(s, 0, 0);
    recv(c, line, sizeof line, 0);
    strcpy(buf, line);
    sprintf(line, "echo %s", buf);
    system(line);
    return 0;
}
