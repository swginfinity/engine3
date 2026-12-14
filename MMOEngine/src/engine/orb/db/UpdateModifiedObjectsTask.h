/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#ifndef UPDATEMODIFIEDOBJECTSTASK_H_
#define UPDATEMODIFIEDOBJECTSTASK_H_

#include "engine/orb/DistributedObjectBroker.h"

#include "engine/orb/db/DOBObjectManager.h"

namespace engine {
	namespace ORB {

	class UpdateModifiedObjectsTask : public Task {
	public:
		UpdateModifiedObjectsTask() {
		}

		void run() {
			if (!DistributedObjectBroker::instance()->isRootBroker())
				return;

			DOBObjectManager* objectManager = DistributedObjectBroker::instance()->getObjectManager();

			// Stopped (shutdown): a run already executing when the task was cancelled does not
			// save and does not re-arm.
			if (objectManager->isPeriodicSaveStopped())
				return;

			// The periodic save is one-shot; a refusal (dumpRunning, another save starting) or a
			// throw would otherwise leave it never re-armed. ensurePeriodicSaveScheduled() re-arms
			// it after every attempt unless a save is in progress or it was stopped.
			// Lock order on this path: own task worker blockMutex -> saveRequestInProgress CAS
			// (createBackup) -> ObjectBrokerDirector lock -> the other workers' blockMutexes (the
			// save barrier; this worker's own is a reentrant no-op via Locker) -> manager lock
			// (updateModifiedObjectsToDatabase, and ensurePeriodicSaveScheduled after the director
			// lock is released). The manager lock must never be held while taking the director
			// lock (finishObjectUpdate releases it before finishBackup for this reason), and it is
			// never held while waiting on a worker's blockMutex (the save takes the barrier BEFORE
			// the manager lock), so this cannot block a concurrent console save's barrier for longer
			// than the brief lock.
			try {
				objectManager->createBackup();
			} catch (...) {
				objectManager->ensurePeriodicSaveScheduled();

				throw;
			}

			objectManager->ensurePeriodicSaveScheduled();
		}
	};

  } // namespace ORB
} // namespace engine

#endif /* UPDATEMODIFIEDOBJECTSTASK_H_ */
