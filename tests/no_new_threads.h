#pragma once

#include <cstddef>

#ifdef __GLIBC__
#include <pthread.h>

namespace minx_test {

/**
 * While this lives, the system refuses each new thread: its stack is larger
 * than the address space.
 */
class NoNewThreads {
public:
  NoNewThreads() {
    ::pthread_getattr_default_np(&old_);
    ::pthread_attr_init(&huge_);
    ::pthread_attr_setstacksize(&huge_, std::size_t{1} << 56);
    ::pthread_setattr_default_np(&huge_);
  }
  ~NoNewThreads() {
    ::pthread_setattr_default_np(&old_);
    ::pthread_attr_destroy(&huge_);
    ::pthread_attr_destroy(&old_);
  }
  NoNewThreads(const NoNewThreads&) = delete;
  NoNewThreads& operator=(const NoNewThreads&) = delete;

private:
  pthread_attr_t old_, huge_;
};

} // namespace minx_test
#endif
