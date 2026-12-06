/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#include "system/lang/Time.h"

#include "Thread.h"

#include "Lockable.h"

#include <cstring>

#include "engine/orb/object/DistributedObject.h"

Lockable::Lockable() {
	threadLockHolder = nullptr;

#ifdef TRACE_LOCKS
	trace = nullptr;
	unlockTrace = nullptr;

	doTrace = true;
#endif

	//lockTime = new Time();

#ifdef LOG_LOCKS
	currentCount = 0;

	lockCount = 0;

	doLog = true;
#endif
}

Lockable::Lockable(const String& s) {
	threadLockHolder = nullptr;

	//lockName = s;

#ifdef TRACE_LOCKS
	trace = nullptr;
	unlockTrace = nullptr;

	doTrace = true;
#endif

	//lockTime = new Time();

#ifdef LOG_LOCKS
	currentCount = 0;

	lockCount = 0;

	doLog = true;
#endif
}

Lockable::~Lockable() {
#ifdef TRACE_LOCKS
	if (trace != nullptr) {
		delete trace;
		trace = nullptr;
	}

	if (unlockTrace != nullptr) {
		delete unlockTrace;
		unlockTrace = nullptr;
	}
#endif

	//delete lockTime;
}

void Lockable::traceDeadlock(const char* modifier) {
#ifdef TRACE_LOCKS
	System::out << "[" << Thread::getCurrentThread()->getName() << "] (" << Time::currentNanoTime() << " nsec) WARNING" << "[" << lockName << "] unable to access "
				<< modifier << "lock #" << currentCount << " at\n";
#endif

	StackTrace::printStackTrace();

#ifdef TRACE_LOCKS
	if (trace != nullptr) {
		System::out << "[" << threadLockHolder->getName() << "] locked at " << lockTime.getMiliTime() << " by\n";
		trace->print();
	} else {
		System::out << "no previous stackTrace created\n";
	}
#endif

	while (true) {
		Thread::sleep(100);
	}
}

// ---------------------------------------------------------------------------------------------
// Held-lock stack (JTL Phase 1). Frozen spec 2.0(a)-(j), 2.2(00).
//
// Nothing below may lock, allocate or log: it runs inside every lock acquire and release of the
// process while armed. The only foreign code is the classifier function pointer.
// ---------------------------------------------------------------------------------------------

namespace sys {
  namespace thread {
	namespace held {

		std::atomic<bool> heldStackArmed{false};

		thread_local HeldEntry heldStack[HELD_STACK_DEPTH];
		thread_local uint16 heldDepth;
		thread_local uint32 heldOverflow;
		thread_local uint16 slotIndexPlus1;
		thread_local bool slotReleased;
		thread_local bool slotFull;

		// stored BEFORE heldStackArmed (release); push loads armed (acquire) then this
		static std::atomic<HeldClassifier> heldClassifier{nullptr};

		static std::atomic<InitTransientHook> initTransientHook{nullptr};

		static std::atomic<uint64> overflowRefusals{0};
		static std::atomic<uint64> popNotFoundHolderNull{0};
		static std::atomic<uint64> popNotFoundHolderCurrent{0};
		static std::atomic<uint64> popNotFoundOverflowCredit{0};
		static std::atomic<uint64> popNotFoundHolderOther{0};
		static std::atomic<uint64> popMissStub{0};
		static std::atomic<uint64> popMissOther{0};
		static std::atomic<uint64> crossThreadRelease{0};
		static std::atomic<uint64> threadSlotFull{0};

		struct Slot {
			std::atomic<uint32> inUse;
			std::atomic<uint32> depth;
			std::atomic<uint32> overflow;
			std::atomic<uint32> maxDepth;
		};

		static Slot slots[HELD_THREAD_SLOTS];

		struct MissRow {
			std::atomic<uintptr_t> address;  //! claimed by CAS from 0
			std::atomic<uintptr_t> holder;
			std::atomic<uint8> stub;
		};

		static MissRow missTable[HELD_MISS_REPORTS];

		static void claimSlot() {
			for (int i = 0; i < HELD_THREAD_SLOTS; ++i) {
				uint32 expected = 0;

				if (slots[i].inUse.load(std::memory_order_relaxed) == 0
						&& slots[i].inUse.compare_exchange_strong(expected, 1, std::memory_order_acquire)) {
					slots[i].depth.store(0, std::memory_order_relaxed);
					slots[i].overflow.store(0, std::memory_order_relaxed);
					slots[i].maxDepth.store(0, std::memory_order_relaxed);

					slotIndexPlus1 = (uint16) (i + 1);

					return;
				}
			}

			slotFull = true;
			threadSlotFull.fetch_add(1, std::memory_order_relaxed);
		}

		static inline void updateSlot() {
			if (slotIndexPlus1 == 0)
				return;

			Slot& slot = slots[slotIndexPlus1 - 1];

			slot.depth.store(heldDepth, std::memory_order_relaxed);
			slot.overflow.store(heldOverflow, std::memory_order_relaxed);

			// only the owning thread writes its slot, so a plain load/store pair is exact
			if (heldDepth > slot.maxDepth.load(std::memory_order_relaxed))
				slot.maxDepth.store(heldDepth, std::memory_order_relaxed);
		}

		// first HELD_MISS_REPORTS distinct addresses; a lost race or a full table skips the report only
		static void reportMiss(uintptr_t address, uintptr_t holder, bool stub) {
			for (int i = 0; i < HELD_MISS_REPORTS; ++i) {
				const uintptr_t seen = missTable[i].address.load(std::memory_order_acquire);

				if (seen == address)
					return;

				if (seen != 0)
					continue;

				uintptr_t expected = 0;

				if (missTable[i].address.compare_exchange_strong(expected, address, std::memory_order_acq_rel)) {
					missTable[i].holder.store(holder, std::memory_order_relaxed);
					missTable[i].stub.store(stub ? 1 : 0, std::memory_order_release);
				}

				return;
			}
		}
	}
  }
}

void Lockable::heldPush(const Lockable* lock, bool isRead) {
	using namespace held;

	// acquire pairs with armHeldStack's release: the classifier store is visible once armed is
	if (!heldStackArmed.load(std::memory_order_acquire))
		return;

	if (slotIndexPlus1 == 0 && !slotReleased && !slotFull)
		claimSlot();

	if (heldDepth >= HELD_STACK_DEPTH) {
		++heldOverflow;
		overflowRefusals.fetch_add(1, std::memory_order_relaxed);

		updateSlot();

		return;
	}

	uint8 kind = HELD_KIND_UNCLASSIFIED;
	uint64 payload = 0;

	const HeldClassifier classifier = heldClassifier.load(std::memory_order_acquire);

	if (classifier != nullptr)
		classifier(lock, isRead, &kind, &payload);

	HeldEntry& entry = heldStack[heldDepth];

	entry.lock = (uintptr_t) lock;
	entry.kind = kind;
	entry.isRead = isRead ? 1 : 0;
	entry.payload = payload;

	++heldDepth;

	updateSlot();
}

void Lockable::heldPop(const Lockable* lock, bool isRead, Thread* holder) {
	using namespace held;

	Thread* const current = Thread::getCurrentThread();

	// ReadWriteLock::unlock does not assert the holder: a lock taken on A and released on B
	// leaves a stale entry on A. Only holder != nullptr && holder != current is cross-thread.
	if (!isRead && holder != nullptr && holder != current)
		crossThreadRelease.fetch_add(1, std::memory_order_relaxed);

	const uintptr_t address = (uintptr_t) lock;

	for (int i = (int) heldDepth - 1; i >= 0; --i) {
		if (heldStack[i].lock != address)
			continue;

		const int above = (int) heldDepth - 1 - i;

		if (above > 0)
			memmove(&heldStack[i], &heldStack[i + 1], above * sizeof(HeldEntry));

		--heldDepth;

		updateSlot();

		return;
	}

	// not found: a push that was refused (overflow credit), a lock taken before arm(), a tryLock,
	// a condition-cleared holder, a recursive inner unlock, or a cross-thread release
	if (heldOverflow > 0) {
		--heldOverflow;

		popNotFoundOverflowCredit.fetch_add(1, std::memory_order_relaxed);

		updateSlot();

		return;
	}

	if (holder == nullptr)
		popNotFoundHolderNull.fetch_add(1, std::memory_order_relaxed);
	else if (holder == current)
		popNotFoundHolderCurrent.fetch_add(1, std::memory_order_relaxed);
	else
		popNotFoundHolderOther.fetch_add(1, std::memory_order_relaxed);

	// popMiss: the lock is alive here (lockReleasing runs before the pthread unlock). The cast
	// follows the classifier rule: no lock, no allocation, no log.
	const bool stub = dynamic_cast<const DistributedObject*>(lock) != nullptr;

	if (stub)
		popMissStub.fetch_add(1, std::memory_order_relaxed);
	else
		popMissOther.fetch_add(1, std::memory_order_relaxed);

	reportMiss(address, (uintptr_t) holder, stub);
}

void Lockable::setHeldClassifier(HeldClassifier classifier) {
	held::heldClassifier.store(classifier, std::memory_order_release);
}

void Lockable::clearHeldClassifier() {
	held::heldClassifier.store(nullptr, std::memory_order_release);
}

void Lockable::armHeldStack() {
	held::heldStackArmed.store(true, std::memory_order_release);
}

HeldStackView Lockable::getHeldStackView() {
	HeldStackView view;

	view.stack = held::heldStack;
	view.depth = held::heldDepth;
	view.overflow = held::heldOverflow;

	return view;
}

void Lockable::getHeldStackCounters(HeldStackCounters* out) {
	using namespace held;

	const auto relaxed = std::memory_order_relaxed;

	out->overflowRefusals = overflowRefusals.load(relaxed);
	out->popNotFoundHolderNull = popNotFoundHolderNull.load(relaxed);
	out->popNotFoundHolderCurrent = popNotFoundHolderCurrent.load(relaxed);
	out->popNotFoundOverflowCredit = popNotFoundOverflowCredit.load(relaxed);
	out->popNotFoundHolderOther = popNotFoundHolderOther.load(relaxed);
	out->popNotFound = out->popNotFoundHolderNull + out->popNotFoundHolderCurrent
			+ out->popNotFoundOverflowCredit + out->popNotFoundHolderOther;
	out->popMissStub = popMissStub.load(relaxed);
	out->popMissOther = popMissOther.load(relaxed);
	out->crossThreadRelease = crossThreadRelease.load(relaxed);
	out->threadSlotFull = threadSlotFull.load(relaxed);
}

int Lockable::getHeldMissReports(HeldMissReport* out, int max) {
	int count = 0;

	for (int i = 0; i < HELD_MISS_REPORTS && count < max; ++i) {
		const uintptr_t address = held::missTable[i].address.load(std::memory_order_acquire);

		if (address == 0)
			continue;

		out[count].address = address;
		out[count].holder = held::missTable[i].holder.load(std::memory_order_relaxed);
		out[count].stub = held::missTable[i].stub.load(std::memory_order_acquire);

		++count;
	}

	return count;
}

int Lockable::heldThreadSlotCount() {
	return HELD_THREAD_SLOTS;
}

bool Lockable::getHeldThreadSlot(int index, HeldThreadSlot* out) {
	if (index < 0 || index >= HELD_THREAD_SLOTS)
		return false;

	const held::Slot& slot = held::slots[index];

	out->inUse = slot.inUse.load(std::memory_order_acquire) != 0;
	out->depth = slot.depth.load(std::memory_order_relaxed);
	out->overflow = slot.overflow.load(std::memory_order_relaxed);
	out->maxDepth = slot.maxDepth.load(std::memory_order_relaxed);

	return true;
}

void Lockable::releaseHeldThreadSlot() {
	using namespace held;

	// written even when unarmed: later locks on this thread (the Thread dtor) must never claim
	// a slot another thread may already own
	if (slotIndexPlus1 != 0) {
		slots[slotIndexPlus1 - 1].inUse.store(0, std::memory_order_release);

		slotIndexPlus1 = 0;
	}

	slotReleased = true;
}

void Lockable::setInitTransientHook(InitTransientHook hook) {
	held::initTransientHook.store(hook, std::memory_order_release);
}

InitTransientHook Lockable::getInitTransientHook() {
	return held::initTransientHook.load(std::memory_order_acquire);
}
