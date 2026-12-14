/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#ifndef DOBOBJECTMANAGER_H_
#define DOBOBJECTMANAGER_H_

#include "engine/util/bytell_hash_map.hpp"

#include "system/platform.h"
#include "system/lang/Pair.h"
#include "system/thread/atomic/AtomicBoolean.h"

#include "engine/core/Task.h"

#include "engine/log/Logger.h"

#include "engine/db/ObjectDatabase.h"
#include "engine/db/ObjectDatabaseManager.h"

#include "engine/util/ObjectFactory.h"
#include "system/util/SynchronizedSortedVector.h"

#include "DistributedObjectDirectory.h"

namespace engine {
	namespace ORB {

	class DistributedObject;
	class DistributedObjectAdapter;
	class DistributedObjectStub;

	class DOBServiceClient;

	class UpdateModifiedObjectsThread;

	class DOBObjectManager : public ReadWriteLock, public Logger {
	protected:
		DistributedObjectDirectory localObjectDirectory;

		AtomicLong nextObjectID;

		ObjectDatabaseManager* databaseManager = nullptr;

		DistributedObjectMap<HashTable<uint64, DistributedObject*>> remoteDeployedObjects;

		Reference<Task*> updateModifiedObjectsTask;

		// Set by cancelUpdateModifiedObjectsTask() (shutdown), cleared by scheduleUpdateToDatabase().
		// While set, nothing re-arms the periodic save. Guarded by the manager lock.
		bool periodicSaveStopped = false;

		// Set by refuseFurtherSaves() once the shutdown save is done; every later save is refused.
		// Guarded by the manager lock.
		bool finalSaveDone = false;

		Vector<UpdateModifiedObjectsThread*> updateModifiedObjectsThreads;

		AtomicBoolean objectUpdateInProgress;

		// Held by createBackup() from before the director lock until the synchronous part
		// of the save returns; see createBackup() for why it must come that early.
		AtomicBoolean saveRequestInProgress;

		AtomicInteger totalUpdatedObjects;
		AtomicInteger totalActuallyChangedObjects;

		class SynchronizedCommittedObjects {
		public:
			Mutex mutex;
			ska::bytell_hash_set<DistributedObject*> objects;

			void put(DistributedObject* obj);
		};

		SynchronizedCommittedObjects committedObjects;

		ska::bytell_hash_set<DistributedObject*> uniqueModifiedObjectValues;
		ska::bytell_hash_set<DistributedObject*> uniqueDeletedFromDbObjectValues;

		int saveCount = 0;
		int saveDeltaCount = 0;

		// Counts FULL saves (reporting opportunities) for ObjectManager.ReportTopInRamEverySaves.
		// Deliberately NOT saveCount, which counts delta saves too -- see executeUpdateThreads().
		int reportSaveCount = 0;

		// Armed by requestInRamReportNextSave(); consumed by the next scheduled save.
		// This exists so an operator NEVER has to fire a manual `save ... report` to get
		// an in-RAM census: forcing a save puts a second one into the same task-manager-
		// stopping path the 5-minute timer already drives, which is the shape behind the
		// save-vs-slowQueue deadlock we have never been able to reproduce on demand.
		// Arming instead costs at most one save interval and cannot overlap by construction.
		AtomicBoolean reportInRamNextSave;

		static int UPDATETODATABASETIME;
		static bool dumpLastModifiedTraces;

	public:
		DOBObjectManager();
		virtual ~DOBObjectManager() {
		}

		enum {
			SAVE_FULL   = 1 << 0,
			SAVE_DELTA  = 1 << 1,
			SAVE_DEBUG  = 1 << 2,
			SAVE_REPORT = 1 << 3,
			SAVE_DUMP   = 1 << 4,
			SAVE_JSON   = 1 << 5
		};

		virtual Reference<DistributedObjectStub*> loadPersistentObject(uint64 objid);

		// Returns true if the save request was handed to the director; false if it was
		// refused (another save starting), a waitIfBusy wait timed out, or this is not the root broker.
		bool createBackup(int flags = SAVE_DELTA, bool waitIfBusy = false);

		// Ask the NEXT scheduled save to emit the in-RAM class census. Does not save
		// anything itself and does not block; returns immediately.
		void requestInRamReportNextSave() {
			reportInRamNextSave.set(true);
		}

		bool isInRamReportArmed() const {
			return reportInRamNextSave.get();
		}

		static void setUpdateToDatabaseTime(int value) {
			UPDATETODATABASETIME = value;
		}

		static int getUpdateToDatabaseTime() {
			return UPDATETODATABASETIME;
		}

		static void setDumpLastModifiedTraces(bool val) {
			dumpLastModifiedTraces = val;
		}

		static bool getDumpLastModifiedTraces() {
			return dumpLastModifiedTraces;
		}

		void scheduleUpdateToDatabase();

		void cancelUpdateModifiedObjectsTask();

		// Called by UpdateModifiedObjectsTask::run() after every periodic save attempt: re-arms
		// the periodic save if no save is in progress, it is not stopped and nothing re-armed it.
		void ensurePeriodicSaveScheduled();

		// Manager-locked read of periodicSaveStopped; UpdateModifiedObjectsTask::run() does not
		// save once the periodic save is stopped.
		bool isPeriodicSaveStopped();

		// Called by the server's shutdown after the shutdown save: every later save is refused.
		void refuseFurtherSaves();

		void updateModifiedObjectsToDatabase(int flags);

		virtual void onUpdateModifiedObjectsToDatabase(int flags) {
		}

		virtual void onCommitData() {
		}

		int commitUpdatePersistentObjectToDB(DistributedObject* object);
		int commitDestroyObjectToDB(uint64 objectID);

		ObjectDatabase* getTable(uint64 objectID) const;

		virtual int updatePersistentObject(DistributedObject* object);

		virtual DistributedObjectAdapter* addObject(DistributedObjectStub* object);

		virtual Reference<DistributedObject*> getObject(uint64 objectID);

		virtual DistributedObjectAdapter* getAdapter(uint64 objectID);

		virtual DistributedObjectAdapter* removeObject(uint64 objectID);

		virtual void createObjectID(const String& name, DistributedObjectStub* object);

		virtual uint64 getNextFreeObjectID();

		DistributedObjectDirectory* getLocalObjectDirectory() {
			return &localObjectDirectory;
		}

	protected:
		using UpdateCollection = ArrayList<Pair<ArrayList<DistributedObject*>*, ArrayList<DistributedObject*>*>>;

		void finishObjectUpdate();
		void checkCommittedObjects();
		UpdateCollection collectModifiedObjectsFromThreads(const ArrayList<Pair<Locker*, TaskWorkerThread*>>& lockers, int flags);

		UpdateModifiedObjectsThread* createUpdateModifiedObjectsThread();

		void dispatchUpdateModifiedObjectsThread(int& currentThread, int& lastThreadCount,
				int& objectsToUpdateCount, engine::db::berkeley::Transaction* transaction,
				ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete, int flags);

		int executeUpdateThreads(ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete,
				ArrayList<DistributedObject* >* objectsToDeleteFromRAM, engine::db::berkeley::Transaction* transaction, int flags);

		int executeDeltaUpdateThreads(UpdateCollection& updateObjects, engine::db::berkeley::Transaction* transaction, int flags);

		int runObjectsMarkedForUpdate(engine::db::berkeley::Transaction* transaction,
				ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>& objectsToDelete,
				ArrayList<DistributedObject* >& objectsToDeleteFromRAM, VectorMap<String, int>* inRamClassCount, int flags);

		void dumpSnapshot(const String& baseFilename, Time timestamp,
				ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete,
				ArrayList<DistributedObject* >* objectsToDeleteFromRAM, int flags);

		void dumpRAMtoJSON(const String& baseFilename, Time timestamp);

		friend class CommitMasterTransactionThread;

	private:
		static AtomicBoolean dumpRunning;
		void dispatchDumpTask(const String& queueName, const String& baseDirname, Vector<uint64> oidsToDump, int taskNumber);
	};

  } // namespace ORB
} // namespace engine

using namespace engine::ORB;

#endif /* DOBOBJECTMANAGER_H_ */
