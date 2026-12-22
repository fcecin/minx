#ifndef _MINXBUCKETCACHE_H_
#define _MINXBUCKETCACHE_H_

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <utility>

/**
 * The clock of a BucketCache, for its flips by time. Empty is `steady_clock`.
 */
using BucketClock = std::function<std::chrono::steady_clock::time_point()>;

/**
 * A cache backed by two rotating unordered maps of K to V.
 * NOTE: This class is thread-safe.
 */
template <typename K, typename V = void, typename Hasher = std::hash<K>,
          typename KeyEqual = std::equal_to<K>>
class BucketCache {
public:
  /**
   * Construct a BucketCache with two rotating buckets.
   * @param cacheSize Cache size (maximum size of one bucket).
   * @param autoFlipSecs If > 0, flip buckets when put() is called and this
   * amount of seconds has elapsed since the last bucket flip; Defaults to 0
   * (disabled).
   * @param clock The clock of the flips; Defaults to `steady_clock`.
   */
  explicit BucketCache(uint64_t cacheSize, int64_t autoFlipSecs = 0,
                       BucketClock clock = {})
      : cacheSize_(cacheSize), activeBucket_(0), autoFlip_(autoFlipSecs),
        clock_(std::move(clock)), lastFlip_(clockNow()) {}

  /**
   * Save an entry in the cache, possibly causing a bucket clear and flip.
   * @param key The key to store.
   * @param value The value to store.
   */
  void put(const K& key, const V& value) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    auto& bucket = cache_[activeBucket_];
    bucket[key] = value;
    if (cacheSize_ > 0 && bucket.size() >= cacheSize_) {
      flip();
    }
  }

  /**
   * Try to save an entry in the cache; never cause a bucket clear and flip.
   * @param key The key to store.
   * @param value The value to store.
   * @return `true` if could insert or update, `false` otherwise.
   */
  bool tryPut(const K& key, const V& value) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    auto& bucket = cache_[activeBucket_];
    auto it = bucket.find(key);
    if (it != bucket.end()) {
      it->second = value;
      return true;
    }
    if (cacheSize_ > 0 && bucket.size() >= cacheSize_) {
      return false;
    }
    bucket[key] = value;
    return true;
  }

  /**
   * Get an entry from the cache.
   * @param key The key to look up.
   * @return The value associated with the key, or an empty std::optional if not
   * found.
   */
  std::optional<V> get(const K& key) const {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    for (int i = 0; i < 2; ++i) {
      const auto& bucket = cache_[(activeBucket_ + i) % 2];
      auto it = bucket.find(key);
      if (it != bucket.end()) {
        return it->second;
      }
    }
    return std::nullopt;
  }

  /**
   * Remove an entry from the cache, if it can be found.
   * @param key Key of entry to remove.
   * @return `true` if an entry was found and removed, `false` otherwise.
   */
  bool erase(const K& key) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    bool erased = false;
    for (int i = 0; i < 2; ++i) {
      auto& bucket = cache_[i];
      auto it = bucket.find(key);
      if (it != bucket.end()) {
        bucket.erase(it);
        erased = true;
      }
    }
    return erased;
  }

  /**
   * Set a new maximum size for a cache bucket.
   * If `size` is 0, both buckets are immediately cleared.
   * @param size The new size.
   */
  void resize(uint64_t size) {
    std::scoped_lock lock(cacheMutex_);
    cacheSize_ = size;
    if (cacheSize_ == 0) {
      cache_[0].clear();
      cache_[1].clear();
      activeBucket_ = 0;
      lastFlip_ = clockNow();
    }
  }

  /**
   * Clear the cache.
   */
  void clear() {
    std::scoped_lock lock(cacheMutex_);
    cache_[0].clear();
    cache_[1].clear();
    activeBucket_ = 0;
    lastFlip_ = clockNow();
  }

private:
  std::chrono::steady_clock::time_point clockNow() const {
    return clock_ ? clock_() : std::chrono::steady_clock::now();
  }

  void checkFlip() const {
    if (autoFlip_.count() > 0) {
      const auto now = clockNow();
      const auto elapsed = now - lastFlip_;
      if (elapsed >= autoFlip_ * 2) {
        cache_[0].clear();
        cache_[1].clear();
        activeBucket_ = 0;
        lastFlip_ = now;
      } else if (elapsed >= autoFlip_) {
        activeBucket_ = 1 - activeBucket_;
        cache_[activeBucket_].clear();
        lastFlip_ += autoFlip_;
      }
    }
  }

  void flip() {
    activeBucket_ = 1 - activeBucket_;
    cache_[activeBucket_].clear();
    lastFlip_ = clockNow();
  }

  uint64_t cacheSize_;
  mutable std::mutex cacheMutex_;
  mutable std::array<std::unordered_map<K, V, Hasher, KeyEqual>, 2> cache_;
  mutable uint64_t activeBucket_;
  std::chrono::seconds autoFlip_;
  BucketClock clock_;
  mutable std::chrono::steady_clock::time_point lastFlip_;
};

/**
 * A cache backed by two rotating unordered sets of elements E.
 * NOTE: This class is thread-safe.
 */
template <typename E, typename Hasher, typename KeyEqual>
class BucketCache<E, void, Hasher, KeyEqual> {
public:
  /**
   * Construct a BucketCache with two rotating buckets.
   * @param cacheSize Cache size (maximum size of one bucket).
   * @param autoFlipSecs If > 0, flip buckets when put() is called and this
   * amount of seconds has elapsed since the last bucket flip; Defaults to 0
   * (disabled).
   * @param clock The clock of the flips; Defaults to `steady_clock`.
   */
  explicit BucketCache(uint64_t cacheSize, int64_t autoFlipSecs = 0,
                       BucketClock clock = {})
      : cacheSize_(cacheSize), activeBucket_(0), autoFlip_(autoFlipSecs),
        clock_(std::move(clock)), lastFlip_(clockNow()) {}

  /**
   * Save an element in the cache, possibly causing a bucket clear and flip.
   * @param element The element to store.
   */
  void put(const E& element) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    auto& bucket = cache_[activeBucket_];
    bucket.insert(element);
    if (cacheSize_ > 0 && bucket.size() >= cacheSize_) {
      flip();
    }
  }

  /**
   * Try to save an element in the cache; never cause a bucket clear and flip.
   * @param element The element to store.
   * @return `true` if could insert or update, `false` otherwise.
   */
  bool tryPut(const E& element) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    auto& bucket = cache_[activeBucket_];
    if (bucket.count(element)) {
      return true;
    }
    if (cacheSize_ > 0 && bucket.size() >= cacheSize_) {
      return false;
    }
    bucket.insert(element);
    return true;
  }

  /**
   * Check if an element exists in the cache.
   * @param element The element to look up.
   * @return `true` if the element is found in either bucket, `false` otherwise.
   */
  bool get(const E& element) const {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    for (int i = 0; i < 2; ++i) {
      const auto& bucket = cache_[(activeBucket_ + i) % 2];
      if (bucket.count(element)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Remove an element from the cache, if it can be found.
   * @param element The element to remove.
   * @return `true` if an entry was found and removed, `false` otherwise.
   */
  bool erase(const E& element) {
    std::scoped_lock lock(cacheMutex_);
    checkFlip();
    bool erased = false;
    for (int i = 0; i < 2; ++i) {
      auto& bucket = cache_[i];
      auto it = bucket.find(element);
      if (it != bucket.end()) {
        bucket.erase(it);
        erased = true;
      }
    }
    return erased;
  }

  /**
   * Set a new maximum size for a cache bucket.
   * If `size` is 0, both buckets are immediately cleared.
   * @param size The new size.
   */
  void resize(uint64_t size) {
    std::scoped_lock lock(cacheMutex_);
    cacheSize_ = size;
    if (cacheSize_ == 0) {
      cache_[0].clear();
      cache_[1].clear();
      activeBucket_ = 0;
      lastFlip_ = clockNow();
    }
  }

  /**
   * Clear the cache.
   */
  void clear() {
    std::scoped_lock lock(cacheMutex_);
    cache_[0].clear();
    cache_[1].clear();
    activeBucket_ = 0;
    lastFlip_ = clockNow();
  }

private:
  std::chrono::steady_clock::time_point clockNow() const {
    return clock_ ? clock_() : std::chrono::steady_clock::now();
  }

  void checkFlip() const {
    if (autoFlip_.count() > 0) {
      const auto now = clockNow();
      const auto elapsed = now - lastFlip_;
      if (elapsed >= autoFlip_ * 2) {
        cache_[0].clear();
        cache_[1].clear();
        activeBucket_ = 0;
        lastFlip_ = now;
      } else if (elapsed >= autoFlip_) {
        activeBucket_ = 1 - activeBucket_;
        cache_[activeBucket_].clear();
        lastFlip_ += autoFlip_;
      }
    }
  }

  void flip() {
    activeBucket_ = 1 - activeBucket_;
    cache_[activeBucket_].clear();
    lastFlip_ = clockNow();
  }

  uint64_t cacheSize_;
  mutable std::mutex cacheMutex_;
  mutable std::array<std::unordered_set<E, Hasher, KeyEqual>, 2> cache_;
  mutable uint64_t activeBucket_;
  std::chrono::seconds autoFlip_;
  BucketClock clock_;
  mutable std::chrono::steady_clock::time_point lastFlip_;
};

#endif