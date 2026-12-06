/*
** Held-lock stack standalone test (JTL Phase 1, engine3 side). No server, no database.
**
** Build and run: see MMOEngine/test/heldstack_test.build.sh
**
** Order matters: the armed flag is never cleared while running, so every UNARMED check
** (a, and the unarmed half of g) runs first.
*/

#include "system/lang.h"

#include "system/thread/Mutex.h"
#include "system/thread/ReadWriteLock.h"
#include "system/thread/Thread.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>

static int failures = 0;
static int checks = 0;

#define CHECK(cond) do { \
	++checks; \
	if (!(cond)) { \
		++failures; \
		std::printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
	} \
} while (0)

static std::atomic<uint64> classifierCalls{0};

// stub classifier: kind 1 = write, 2 = read; payload = call number
static void stubClassifier(const Lockable* lock, bool isRead, uint8* kind, uint64* payload) {
	*kind = isRead ? 2 : 1;
	*payload = ++classifierCalls;
}

static HeldStackCounters counters() {
	HeldStackCounters c;

	Lockable::getHeldStackCounters(&c);

	return c;
}

static int slotsInUse() {
	int n = 0;

	for (int i = 0; i < Lockable::heldThreadSlotCount(); ++i) {
		HeldThreadSlot s;

		if (Lockable::getHeldThreadSlot(i, &s) && s.inUse)
			++n;
	}

	return n;
}

static uint64 popMiss(const HeldStackCounters& c) {
	return c.popMissStub + c.popMissOther;
}

class FuncThread : public Thread {
	void (*fn)(void*);
	void* arg;

public:
	FuncThread(void (*f)(void*), void* a) : fn(f), arg(a) {
	}

	void run() {
		fn(arg);
	}
};

static void runEngineThread(void (*fn)(void*), void* arg) {
	FuncThread t(fn, arg);

	t.start();
	t.join();
}

// ns per lock+unlock pair
static double timePairs(Mutex& m, ReadWriteLock& rw, int n) {
	const auto t0 = std::chrono::steady_clock::now();

	for (int i = 0; i < n; ++i) {
		m.lock();
		m.unlock();
	}

	const auto t1 = std::chrono::steady_clock::now();

	return std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / (double) n;
}

static double timeRwPairs(ReadWriteLock& rw, int n) {
	const auto t0 = std::chrono::steady_clock::now();

	for (int i = 0; i < n; ++i) {
		rw.wlock();
		rw.unlock();
	}

	const auto t1 = std::chrono::steady_clock::now();

	return std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / (double) n;
}

static double timeReadPairs(ReadWriteLock& rw, int n) {
	const auto t0 = std::chrono::steady_clock::now();

	for (int i = 0; i < n; ++i) {
		rw.rlock();
		rw.runlock();
	}

	const auto t1 = std::chrono::steady_clock::now();

	return std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / (double) n;
}

static Mutex nested[257];

// (e) state
static ReadWriteLock crossLock;
static std::atomic<int> crossStage{0};
static uint16 crossStaleDepth = 0;

static void crossThreadA(void*) {
	crossLock.wlock();

	crossStaleDepth = Lockable::getHeldStackView().depth;

	crossStage.store(1);

	while (crossStage.load() < 2)
		std::this_thread::yield();
}

static void crossThreadB(void*) {
	while (crossStage.load() < 1)
		std::this_thread::yield();

	crossLock.unlock();

	crossStage.store(2);
}

int main() {
	const int N = 1000000;

	Mutex m1, m2;
	ReadWriteLock rw1, rw2;

	std::printf("heldstack_test\n");

	// ---- (a) unarmed: pushes nothing
	std::printf("(a) unarmed\n");
	{
		const HeldStackCounters c0 = counters();

		m1.lock();
		rw1.wlock();
		rw2.rlock();

		CHECK(Lockable::getHeldStackView().depth == 0);
		CHECK(!Lockable::isHeldStackArmed());

		rw2.runlock();
		rw1.unlock();
		m1.unlock();

		const HeldStackCounters c1 = counters();

		CHECK(Lockable::getHeldStackView().depth == 0);
		CHECK(c1.popNotFound == c0.popNotFound);
		CHECK(c1.overflowRefusals == c0.overflowRefusals);
		CHECK(classifierCalls.load() == 0);
	}

	// ---- (g, unarmed half)
	const double unarmedMutex = timePairs(m1, rw1, N);
	const double unarmedRw = timeRwPairs(rw1, N);
	const double unarmedRead = timeReadPairs(rw1, N);

	// ---- arm: classifier first, then the flag
	Lockable::setHeldClassifier(stubClassifier);
	Lockable::armHeldStack();

	CHECK(Lockable::isHeldStackArmed());

	// ---- (b) armed: nested Mutex + ReadWriteLock write and read, out-of-order pop
	std::printf("(b) armed nesting, out-of-order pop\n");
	{
		const HeldStackCounters c0 = counters();
		const uint64 calls0 = classifierCalls.load();

		m1.lock();
		rw1.wlock();
		rw2.rlock();

		HeldStackView v = Lockable::getHeldStackView();

		CHECK(v.depth == 3);
		CHECK(v.overflow == 0);
		CHECK(classifierCalls.load() == calls0 + 3);

		if (v.depth == 3) {
			CHECK(v.stack[0].lock == (uintptr_t) static_cast<Lockable*>(&m1));
			CHECK(v.stack[1].lock == (uintptr_t) static_cast<Lockable*>(&rw1));
			CHECK(v.stack[2].lock == (uintptr_t) static_cast<Lockable*>(&rw2));

			CHECK(v.stack[0].isRead == 0 && v.stack[1].isRead == 0 && v.stack[2].isRead == 1);
			CHECK(v.stack[0].kind == 1 && v.stack[1].kind == 1 && v.stack[2].kind == 2);
			CHECK(v.stack[0].payload == calls0 + 1 && v.stack[1].payload == calls0 + 2 && v.stack[2].payload == calls0 + 3);
		}

		// release the MIDDLE one first: [m1, rw1, rw2] -> [m1, rw2]
		rw1.unlock();

		v = Lockable::getHeldStackView();

		CHECK(v.depth == 2);

		if (v.depth == 2) {
			CHECK(v.stack[0].lock == (uintptr_t) static_cast<Lockable*>(&m1));
			CHECK(v.stack[1].lock == (uintptr_t) static_cast<Lockable*>(&rw2));
			CHECK(v.stack[1].isRead == 1 && v.stack[1].kind == 2);
		}

		// then the BOTTOM one: [m1, rw2] -> [rw2]
		m1.unlock();

		v = Lockable::getHeldStackView();

		CHECK(v.depth == 1);

		if (v.depth == 1)
			CHECK(v.stack[0].lock == (uintptr_t) static_cast<Lockable*>(&rw2));

		rw2.runlock();

		CHECK(Lockable::getHeldStackView().depth == 0);

		const HeldStackCounters c1 = counters();

		CHECK(c1.popNotFound == c0.popNotFound);
		CHECK(popMiss(c1) == popMiss(c0));
	}

	// ---- (c) 257 nested Mutexes
	std::printf("(c) 257 nested mutexes\n");
	{
		const HeldStackCounters c0 = counters();

		for (int i = 0; i < 257; ++i)
			nested[i].lock();

		HeldStackView v = Lockable::getHeldStackView();
		const HeldStackCounters c1 = counters();

		CHECK(v.depth == HELD_STACK_DEPTH);
		CHECK(v.overflow == 1);
		CHECK(c1.overflowRefusals == c0.overflowRefusals + 1);

		for (int i = 256; i >= 0; --i)
			nested[i].unlock();

		v = Lockable::getHeldStackView();

		const HeldStackCounters c2 = counters();

		CHECK(v.depth == 0);
		CHECK(v.overflow == 0);
		CHECK(popMiss(c2) == popMiss(c0));
		CHECK(c2.popNotFoundOverflowCredit == c0.popNotFoundOverflowCredit + 1);
		CHECK(c2.overflowRefusals == c0.overflowRefusals + 1);
	}

	// ---- (d) tryLock'd Mutex released
	std::printf("(d) tryLock'd mutex\n");
	{
		const HeldStackCounters c0 = counters();

		CHECK(m2.tryLock());
		CHECK(Lockable::getHeldStackView().depth == 0);

		m2.unlock();

		const HeldStackCounters c1 = counters();

		CHECK(c1.popMissOther == c0.popMissOther + 1);
		CHECK(c1.popMissStub == c0.popMissStub);
		CHECK(c1.crossThreadRelease == c0.crossThreadRelease);
		CHECK(c1.popNotFoundHolderNull == c0.popNotFoundHolderNull + 1);
		CHECK(Lockable::getHeldStackView().depth == 0);

		HeldMissReport rep[HELD_MISS_REPORTS];
		const int n = Lockable::getHeldMissReports(rep, HELD_MISS_REPORTS);

		bool found = false;

		for (int i = 0; i < n; ++i) {
			if (rep[i].address == (uintptr_t) static_cast<Lockable*>(&m2)) {
				found = true;
				CHECK(rep[i].stub == 0);
				CHECK(rep[i].holder == 0);
			}
		}

		CHECK(found);
	}

	// ---- (e) write-locked on engine thread A, unlocked on engine thread B
	std::printf("(e) cross-thread release\n");
	{
		const HeldStackCounters c0 = counters();
		const int slots0 = slotsInUse();

		FuncThread a(crossThreadA, nullptr);
		FuncThread b(crossThreadB, nullptr);

		a.start();
		b.start();
		a.join();
		b.join();

		const HeldStackCounters c1 = counters();

		CHECK(c1.crossThreadRelease == c0.crossThreadRelease + 1);
		CHECK(crossStaleDepth == 1);

		// B's pop did not find it: a popMiss on a plain ReadWriteLock
		CHECK(c1.popMissOther == c0.popMissOther + 1);
		CHECK(c1.popNotFoundHolderOther == c0.popNotFoundHolderOther + 1);

		// both engine threads claimed a slot and released it in the epilogue
		CHECK(slotsInUse() == slots0);
	}

	// ---- (f) a std::thread (no engine Thread)
	std::printf("(f) std::thread\n");
	{
		const HeldStackCounters c0 = counters();
		const int slots0 = slotsInUse();

		uint16 depthInside = 0, depthAfter = 99;

		std::thread t([&]() {
			Mutex mt;
			ReadWriteLock rt;

			mt.lock();
			rt.wlock();
			depthInside = Lockable::getHeldStackView().depth;
			rt.unlock();
			mt.unlock();

			rt.rlock();
			rt.runlock();

			depthAfter = Lockable::getHeldStackView().depth;
		});

		t.join();

		const HeldStackCounters c1 = counters();

		CHECK(depthInside == 2);
		CHECK(depthAfter == 0);
		CHECK(c1.popNotFound == c0.popNotFound);
		CHECK(c1.crossThreadRelease == c0.crossThreadRelease);

		// the std::thread claimed a slot and never releases it (named gap): one more in use
		CHECK(slotsInUse() == slots0 + 1);
	}

	// ---- (h) stop(): later pushes are unclassified
	std::printf("(h) clearHeldClassifier\n");
	{
		Lockable::clearHeldClassifier();

		const uint64 calls0 = classifierCalls.load();

		m1.lock();

		HeldStackView v = Lockable::getHeldStackView();

		CHECK(v.depth == 1);

		if (v.depth == 1)
			CHECK(v.stack[0].kind == HELD_KIND_UNCLASSIFIED && v.stack[0].payload == 0);

		m1.unlock();

		CHECK(classifierCalls.load() == calls0);
		CHECK(Lockable::getHeldStackView().depth == 0);

		Lockable::setHeldClassifier(stubClassifier);
	}

	// ---- (g, armed half)
	const double armedMutex = timePairs(m1, rw1, N);
	const double armedRw = timeRwPairs(rw1, N);
	const double armedRead = timeReadPairs(rw1, N);

	std::printf("(g) N=%d lock/unlock pairs, ns per pair (stub classifier)\n", N);
	std::printf("    Mutex            unarmed %8.2f   armed %8.2f\n", unarmedMutex, armedMutex);
	std::printf("    RWLock write     unarmed %8.2f   armed %8.2f\n", unarmedRw, armedRw);
	std::printf("    RWLock read      unarmed %8.2f   armed %8.2f\n", unarmedRead, armedRead);

	const HeldStackCounters cf = counters();

	std::printf("final counters: overflowRefusals=%llu popNotFound=%llu (null=%llu current=%llu credit=%llu other=%llu) popMissStub=%llu popMissOther=%llu crossThreadRelease=%llu threadSlotFull=%llu\n",
			(unsigned long long) cf.overflowRefusals, (unsigned long long) cf.popNotFound,
			(unsigned long long) cf.popNotFoundHolderNull, (unsigned long long) cf.popNotFoundHolderCurrent,
			(unsigned long long) cf.popNotFoundOverflowCredit, (unsigned long long) cf.popNotFoundHolderOther,
			(unsigned long long) cf.popMissStub, (unsigned long long) cf.popMissOther,
			(unsigned long long) cf.crossThreadRelease, (unsigned long long) cf.threadSlotFull);

	std::printf("%d checks, %d failed: %s\n", checks, failures, failures ? "FAIL" : "PASS");

	return failures ? 1 : 0;
}
