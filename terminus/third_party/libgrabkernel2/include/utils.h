#ifndef utils_h
#define utils_h

#include <Foundation/Foundation.h>
#include <stdio.h>

#define LIBGRABKERNEL2_USE_LOG_PREFIX 1

#if LIBGRABKERNEL2_USE_LOG_PREFIX
#define LOG_PREFIX "libgrabkernel2: "
#else
#define LOG_PREFIX ""
#endif

#define LOG(fmt, ...) printf(LOG_PREFIX fmt, ##__VA_ARGS__)

// The last error is kept so the caller can show why a download failed.
void grabkernel_record_error(const char *format, ...) __attribute__((format(printf, 1, 2)));
NSString *grabkernel_last_error(void);
void grabkernel_clear_error(void);

#define ERRLOG(fmt, ...) do { \
    grabkernel_record_error(fmt, ##__VA_ARGS__); \
    LOG("ERROR: " fmt, ##__VA_ARGS__); \
} while (0)

#ifdef DEBUG
#define DBGLOG(fmt, ...) LOG("DEBUG: " fmt, ##__VA_ARGS__)
#else
#define DBGLOG(fmt, ...)
#endif

NSString *getOsStr(void);
NSString *getBuild(void);
NSString *getModelIdentifier(void);
NSString *getBoardconfig(void);

#endif /* utils_h */

