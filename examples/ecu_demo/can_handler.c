/*
 * can_handler.c  --  sample ECU CAN-frame handler (DELIBERATELY FLAWED)
 * Demo target for ECU Sentinel static analysis (MISRA C:2012 / :2025).
 * Each function below contains a real, detectable defect.
 */
#include <stdio.h>      /* banned I/O header in the freestanding ECU profile */
#include <stdlib.h>
#include <string.h>

typedef unsigned char  uint8_t;
typedef unsigned short uint16_t;

#define MAX_DLC 8

/* 1) uninitialized read: status is returned before it is ever assigned */
uint8_t frame_status(uint8_t dlc)
{
    uint8_t status;
    if (dlc > MAX_DLC) {
        status = 1;
    }
    return status;               /* status is undefined when dlc <= MAX_DLC */
}

/* 2) assignment used as a condition (== was intended) */
int crc_ok(uint16_t received)
{
    uint16_t computed;
    if (computed = received) {   /* '=' should be '==' */
        return 1;
    }
    return 0;                     /* also: multiple return points */
}

/* 3) 'if' body without braces -- a second statement is NOT guarded */
void log_overflow(uint8_t dlc)
{
    if (dlc > MAX_DLC)
        printf("overflow ");     /* banned function (stdio) */
        printf("dlc=%u\n", dlc); /* runs unconditionally -- brace bug */
}

/* 4) goto-based control flow + banned library calls */
int dispatch(const char *cmd)
{
    int rc;
    if (cmd == NULL) {
        goto fail;               /* goto */
    }
    rc = atoi(cmd);              /* banned: atoi */
    system(cmd);                 /* banned + unsafe: system() */
    return rc;
fail:
    return -1;
}

/* 5) unbounded copy into a fixed buffer */
void copy_id(char *dst, const char *src)
{
    strcpy(dst, src);            /* unbounded copy */
}

int main(void)
{
    char buf[4];
    copy_id(buf, "0x18FF50E5");
    (void)frame_status(9);
    (void)crc_ok(0x1234);
    log_overflow(9);
    return dispatch("42");
}
