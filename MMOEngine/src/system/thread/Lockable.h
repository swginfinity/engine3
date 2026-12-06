/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#ifndef LOCKABLE_H_
#define LOCKABLE_H_

#include "system/platform.h"

#include <pthread.h>

#include <atomic>
#include <cstdint>

#include "system/lang/String.h"

#include "system/lang/StackTrace.h"
#include "system/lang/Time.h"

#include "atomic/AtomicInteger.h"
#include "atomic/AtomicReference.h"

#include "Thread.h"

#ifndef TRACE_REFERENCES
#define TRACE_BLOCK_TIME
#endif

namespace sys {
  namespace lang {
	  class Time;
  }
}

namespace sys {
  namespace thread {

	class Mutex;
	class Lockable;

	/*
	 * HELD-LOCK STACK (JTL Phase 1, dev-only measurement; see the frozen spec 2.0/2.2(00)).
	 *
	 * A per-thread array of the Lockables the thread currently holds, filled by lockAcquired and
	 * drained by lockReleasing while heldStackArmed is set. Everything here is plain POD in TLS or
	 * global atomics: push/pop never lock, allocate or log. The only code that runs inside push is
	 * the classifier function pointer Core3 installs, which must obey the same rule.
	 */
	constexpr int HELD_STACK_DEPTH = 256;
	constexpr int HELD_THREAD_SLOTS = 1024;
	constexpr int HELD_MISS_REPORTS = 16;

	//! kind stored when no classifier is installed (never armed with one, or cleared by stop())
	constexpr uint8 HELD_KIND_UNCLASSIFIED = 0;

	struct HeldEntry {
		uintptr_t lock;   //! address of the Lockable (value only, never dereferenced after push)
		uint8 kind;       //! classifier verdict at push time
		uint8 isRead;
		uint64 payload;   //! classifier's: an OID, or a static name pointer for owner-less typed locks
	};

	//! called at push, armed only; must not lock, allocate, log or call a Core3 accessor
	typedef void (*HeldClassifier)(const Lockable* lock, bool isRead, uint8* kind, uint64* payload);

	//! called from ManagedObjectImplementation::initializeTransientMembers with its `this`
	//! (the ManagedObjectImplementation*, as a void*; the servant)
	typedef void (*InitTransientHook)(const void* servantThis);

	//! read-only view of the CURRENT thread's stack
	struct HeldStackView {
		const HeldEntry* stack;
		uint16 depth;
		uint32 overflow;
	};

	//! global monotone counters; read as deltas
	struct HeldStackCounters {
		uint64 overflowRefusals;
		uint64 popNotFound;                    //! = the four causes below summed
		uint64 popNotFoundHolderNull;          //! not on the stack, holder == nullptr
		uint64 popNotFoundHolderCurrent;       //! not on the stack, holder == current thread
		uint64 popNotFoundOverflowCredit;      //! not on the stack, absorbed by heldOverflow > 0
		uint64 popNotFoundHolderOther;         //! not on the stack, holder is another thread (cross-thread release)
		uint64 popMissStub;                    //! popNotFound without overflow credit, lock is a DistributedObject
		uint64 popMissOther;                   //! popNotFound without overflow credit, any other lock
		uint64 crossThreadRelease;             //! write release with holder != nullptr && holder != current
		uint64 threadSlotFull;                 //! threads that found all HELD_THREAD_SLOTS claimed
	};

	//! one popMiss report-table row (first HELD_MISS_REPORTS distinct addresses)
	struct HeldMissReport {
		uintptr_t address;
		uintptr_t holder;   //! Thread* seen at release, as a value
		uint8 stub;         //! 1 = the lock was a DistributedObject at release
	};

	//! snapshot of one global thread slot
	struct HeldThreadSlot {
		bool inUse;
		uint32 depth;
		uint32 overflow;
		uint32 maxDepth;
	};

	namespace held {
		//! the armed gate: one relaxed load per lock acquire and release when unarmed
		extern std::atomic<bool> heldStackArmed;

		//! per-thread storage, zero-initialised POD; defined in Lockable.cpp
		extern thread_local HeldEntry heldStack[HELD_STACK_DEPTH];
		extern thread_local uint16 heldDepth;
		extern thread_local uint32 heldOverflow;
		extern thread_local uint16 slotIndexPlus1; //! 0 = no slot; slot i is stored as i + 1
		extern thread_local bool slotReleased;     //! set by the thread's epilogue: never claim again
		extern thread_local bool slotFull;         //! claim found no free slot: counted once, never retried
	}

	class CAPABILITY("mutex") Lockable {
	protected:
		//String lockName;

		AtomicReference<Thread*> threadLockHolder;
		AtomicInteger readLockCount;

#ifdef TRACE_LOCKS
		StackTrace* trace;
		StackTrace* unlockTrace;

		Time lockTime;

		bool doTrace;
#endif

#ifdef LOG_LOCKS
		AtomicInteger lockCount;
		int currentCount;

		bool doLog;
#endif

	public:
		Lockable();
		Lockable(const String& s);

		virtual ~Lockable();

		ACQUIRE() virtual void lock(bool doLock = true) = 0;
		ACQUIRE() virtual void lock(Lockable* lockable) = 0;

		RELEASE() virtual void unlock(bool doLock = true) = 0;

	private:
		static void heldPush(const Lockable* lock, bool isRead);
		static void heldPop(const Lockable* lock, bool isRead, Thread* holderBeforeClear);

	protected:
		inline uint64 lockAcquiring(const char* modifier = "") {
		#ifdef LOG_LOCKS
			int cnt = lockCount.increment();

			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< "] acquiring " << modifier << "lock #" << cnt << "\n";
		#endif

		#ifdef TRACE_BLOCK_TIME
			return Time::currentNanoTime(Time::MONOTONIC_TIME);
		#else
			return 0;
		#endif
		}

		inline uint64 lockAcquiring(Lockable* lockable, const char* modifier = "") {
		#ifdef LOG_LOCKS
			int cnt = lockCount.increment();

			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< " (" << lockable->lockName << ")] acquiring cross "
							<< modifier << "lock #" << cnt << "\n";
		#endif

		#ifdef TRACE_BLOCK_TIME
			return Time::currentNanoTime(Time::MONOTONIC_TIME);
		#else
			return 0;
		#endif
		}

		inline uint64 lockAcquired(const char* modifier = "") {
		#ifdef LOG_LOCKS
			currentCount = cnt;

			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< "] acquired " << modifier << "lock #" << cnt << "\n";
		#endif

		#ifdef TRACE_LOCKS
			if (modifier[0] != 'r')
				refreshTrace();
		#endif

			if (modifier[0] != 'r')
				threadLockHolder.set(Thread::getCurrentThread(), std::memory_order_relaxed);

			// unarmed cost: this one relaxed load
			if (held::heldStackArmed.load(std::memory_order_relaxed))
				heldPush(this, modifier[0] == 'r');

		#ifdef TRACE_BLOCK_TIME
			return Time::currentNanoTime(Time::MONOTONIC_TIME);
		#else
			return 0;
		#endif
		}

		inline uint64 lockAcquired(Lockable* lockable, const char* modifier = "") {
		#ifdef LOG_LOCKS
			currentCount = cnt;

			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< " (" << lockable->lockName << ")] acquired cross "
							<< modifier << "lock #" << cnt << "\n";
		#endif

		#ifdef TRACE_LOCKS
			if (modifier[0] != 'r')
				refreshTrace();
		#endif

			if (modifier[0] != 'r')
				threadLockHolder.set(Thread::getCurrentThread(), std::memory_order_relaxed);

			// unarmed cost: this one relaxed load
			if (held::heldStackArmed.load(std::memory_order_relaxed))
				heldPush(this, modifier[0] == 'r');

		#ifdef TRACE_BLOCK_TIME
			return Time::currentNanoTime(Time::MONOTONIC_TIME);
		#else
			return 0;
		#endif
		}

		inline void lockReleasing(const char* modifier = "") {
			// the holder is compared to the current thread BEFORE it is cleared (cross-thread release)
			const bool heldArmed = held::heldStackArmed.load(std::memory_order_relaxed);
			Thread* heldHolder = heldArmed ? threadLockHolder.get() : nullptr;

			if (modifier[0] != 'r') {
				threadLockHolder.set(nullptr, std::memory_order_relaxed);
			}

			if (heldArmed)
				heldPop(this, modifier[0] == 'r', heldHolder);

		#ifdef TRACE_LOCKS
			if (modifier[0] != 'r') {
				deleteTrace();

				refreshUnlockTrace();
			}
		#endif

		#ifdef LOG_LOCKS
			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< "] releasing " << modifier << "lock #" << currentCount << "\n";
		#endif
		}

		inline void lockReleased(const char* modifier = "") {
		#ifdef LOG_LOCKS
			if (doLog)
				System::out << "(" << Time::currentNanoTime() << " nsec) [" << lockName
							<< "] released " << modifier << "lock #" << currentCount << "\n";
		#endif
		}

		void traceDeadlock(const char* modifier = "");

		inline void refreshTrace() {
		#ifdef TRACE_LOCKS
			if (doTrace) {
				if (trace != nullptr)
					delete trace;

				trace = new StackTrace();
			}
		#endif

		}

		inline void deleteTrace() {
		#ifdef TRACE_LOCKS
			if (doTrace) {
				if (trace != nullptr) {
					delete trace;
					trace = nullptr;
				}
			}
		#endif
		}

		inline void refreshUnlockTrace() {
		#ifdef TRACE_LOCKS
			if (doTrace) {
				if (unlockTrace != nullptr)
					delete unlockTrace;

				unlockTrace = new StackTrace();
			}
		#endif
		}

		inline void deleteUnlockTrace() {
		#ifdef TRACE_LOCKS
			if (doTrace) {
				if (unlockTrace != nullptr) {
					delete unlockTrace;
					unlockTrace = nullptr;
				}
			}
		#endif
		}

		inline void clearCurrentLockHolder() {
			threadLockHolder.set(nullptr, std::memory_order_relaxed);
		}

		inline void setCurrentLockHolder(Thread*  thread) {
			threadLockHolder.set(thread, std::memory_order_relaxed);
		}

	public:
		inline bool isLockedByCurrentThread() const {
			return threadLockHolder.get() == Thread::getCurrentThread();
		}

		inline bool isReadLocked() const {
			 return readLockCount > 0;
		}

		inline Thread* getLockHolderThread() {
			return threadLockHolder.get();
		}

		// held-lock stack interface (frozen spec 2.2(00))

		//! install the classifier; call BEFORE armHeldStack (release order)
		static void setHeldClassifier(HeldClassifier classifier);

		//! stop(): later pushes store kind HELD_KIND_UNCLASSIFIED and no Core3 code runs
		static void clearHeldClassifier();

		//! one global flag, never cleared while running
		static void armHeldStack();

		static bool isHeldStackArmed() {
			return held::heldStackArmed.load(std::memory_order_relaxed);
		}

		//! the CURRENT thread's stack, depth and overflow
		static HeldStackView getHeldStackView();

		static void getHeldStackCounters(HeldStackCounters* out);

		//! copies up to max rows of the popMiss report table; returns the number of populated rows
		static int getHeldMissReports(HeldMissReport* out, int max);

		//! global thread slots (devjtl state / marker): index 0 .. heldThreadSlotCount()-1
		static int heldThreadSlotCount();
		static bool getHeldThreadSlot(int index, HeldThreadSlot* out);

		//! Thread::executeThread's epilogue, before onThreadEnd / delete impl
		static void releaseHeldThreadSlot();

		static void setInitTransientHook(InitTransientHook hook);
		static InitTransientHook getInitTransientHook();

		// setters
		inline void setLockName(const String& s) {
			//lockName = s;
		}

		inline void setLockLogging(bool dolog) {
#ifdef LOG_LOCKS
			doLog = dolog;
#endif
		}

		inline void setLockTracing(bool tracing) {
#ifdef TRACE_LOCKS
			doTrace = tracing;
#endif
		}
	};

  } // namespace thread
} //namespace sys

using namespace sys::thread;



#endif /*LOCKABLE_H_*/
