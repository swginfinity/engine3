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

			// The periodic save is one-shot; a refusal (dumpRunning, another save starting) or a
			// throw would otherwise leave it never re-armed. ensurePeriodicSaveScheduled() re-arms
			// it after every attempt unless a save is in progress or it was stopped.
			// Lock order: this task worker holds its own blockMutex, then takes the manager lock,
			// the same order as updateModifiedObjectsToDatabase (barrier, then manager lock). The
			// manager lock is never held while waiting on a worker's blockMutex (the save takes the
			// barrier BEFORE the manager lock), so this cannot block a concurrent console save's
			// barrier for longer than the brief lock.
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
