/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/
/*
 * DOBObjectManager.cpp
 *
 *  Created on: 20/08/2009
 *      Author: victor
 */

#ifndef DOBOBJECTMANAGER_CPP_
#define DOBOBJECTMANAGER_CPP_

#include <cstddef>
#include <sstream>
#include <iomanip>

#include "system/platform.h"

#ifndef PLATFORM_WIN
#include <unistd.h>
#endif

#include <chrono>

#include "engine/core/TaskWorkerThread.h"

#include "engine/orb/DistributedObjectBroker.h"

#include "engine/service/proto/BaseProtocol.h"

#include "engine/core/ManagedObject.h"

#include "engine/orb/control/ObjectBrokerDirector.h"
#include "engine/orb/control/ObjectBrokerAgent.h"

#include "engine/orb/messages/DOBServiceClient.h"
#include "engine/orb/messages/RemoteObjectBroker.h"
#include "engine/orb/messages/SendObjectDataMessage.h"

#include "UpdateModifiedObjectsTask.h"
#include "UpdateModifiedObjectsThread.h"

#include "CommitMasterTransactionThread.h"

#include "engine/util/flat_hash_map.hpp"

int DOBObjectManager::UPDATETODATABASETIME = 300000;
bool DOBObjectManager::dumpLastModifiedTraces = false;
AtomicBoolean DOBObjectManager::dumpRunning = false;

namespace DOB {
	static int MAXOBJECTSTOUPDATEPERTHREAD = 15000;
	static int INITIALUPDATEMODIFIEDOBJECTSTHREADS = 2;
	static int MIN_UPDATE_THREADS = 2;
	static int MAX_UPDATE_THREADS = 8;

	const ArrayList<void*>& getIgnoreAddresses() {
		const static ArrayList<void*> vec = [] () {
			ArrayList<void*> addressVector;

			const auto addresses = Core::getPropertyVector("ObjectManager.ignoreModifiedTraces");

			for (const auto& address : addresses) {
				if (address.beginsWith("0x")) {
					std::ptrdiff_t val = UnsignedLong::hexvalueOf(address.subString(2));

					addressVector.emplace(reinterpret_cast<void*>(val));
				}
			}

			return addressVector;
		} ();

		return vec;
	}

	bool containsIgnoreAddress(const StackTrace& trace) {
		const auto& addresses = getIgnoreAddresses();

		for (const auto& address : addresses) {
			if (trace.containsAddress(address)) {
				return true;
			}
		}

		return false;
	}
}

DOBObjectManager::DOBObjectManager() : Logger("ObjectManager") {
	nextObjectID = Core::getLongProperty("ObjectManager.initialObjectID", 0x1000000); // reserving first ids for snapshot objects

	Core::initializeProperties("ObjectManager");

	DOB::INITIALUPDATEMODIFIEDOBJECTSTHREADS = Core::getIntProperty("ObjectManager.initialUpdateModifiedObjectsThreads", DOB::INITIALUPDATEMODIFIEDOBJECTSTHREADS);
	DOB::MAXOBJECTSTOUPDATEPERTHREAD = Core::getIntProperty("ObjectManager.maxObjectsToUpdatePerThread", DOB::MAXOBJECTSTOUPDATEPERTHREAD);
	DOB::MIN_UPDATE_THREADS = Core::getIntProperty("ObjectManager.minUpdateThreads", DOB::MIN_UPDATE_THREADS);
	DOB::MAX_UPDATE_THREADS = Core::getIntProperty("ObjectManager.maxUpdateThreads", DOB::MAX_UPDATE_THREADS);
	UPDATETODATABASETIME = Core::getIntProperty("ObjectManager.updateToDatabaseTime", UPDATETODATABASETIME);
	dumpLastModifiedTraces = Core::getIntProperty("ObjectManager.trackLastUpdatedTrace", 0);

	objectUpdateInProgress = false;
	totalUpdatedObjects = 0;
	//committedObjects.setNoDuplicateInsertPlan();

	updateModifiedObjectsTask = new UpdateModifiedObjectsTask();
	//updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);

	for (int i = 0; i < DOB::INITIALUPDATEMODIFIEDOBJECTSTHREADS; ++i) {
		createUpdateModifiedObjectsThread();
	}

	CommitMasterTransactionThread::instance()->start();
}

bool DOBObjectManager::createBackup(int flags, bool waitIfBusy) {
	if (!DistributedObjectBroker::instance()->isRootBroker()) {
		warning("remote backup creation not implemented yet");
		return false;
	}

	// Only one save may be on its way into the director at a time, and this guard must be
	// taken BEFORE the director lock and before any worker is paused. A task worker running
	// the periodic save holds its own blockMutex for the whole task; if it blocked on the
	// director mutex while another save (e.g. the console save) held the director and was
	// pausing workers, that save would wait on the worker's blockMutex forever and the whole
	// server would hang. A refused caller returns at once, so a refused worker releases its
	// blockMutex and the running save's barrier completes. A task worker therefore never waits.
	// Refusals do not reschedule here; the periodic task's run() re-arms through
	// ensurePeriodicSaveScheduled() if no save is in progress.
	Thread* thread = Thread::getCurrentThread();

	if (waitIfBusy && thread != nullptr && thread->asTaskWorkerThread() != nullptr)
		waitIfBusy = false;

	// Both waits below are bounded to 600 s each. Before this, the shutdown save would hang
	// forever in the same situation (a save that never finished); bounded, it logs which wait
	// timed out and returns without saving, which makes the hang diagnosable.
	static const int64 WAIT_IF_BUSY_TIMEOUT_MS = 600 * 1000;

	Time guardWaitStart(Time::MONOTONIC_TIME);

	while (!saveRequestInProgress.compareAndSet(false, true)) {
		if (!waitIfBusy) {
			error() << "createBackup: another save is starting on another thread; request refused";
			return false;
		}

		if (guardWaitStart.miliDifference(Time::MONOTONIC_TIME) >= WAIT_IF_BUSY_TIMEOUT_MS) {
			error() << "createBackup: timed out after 600 s waiting for another save request to finish starting (save request guard); NOT saving";
			return false;
		}

		Thread::sleep(100);
	}

	// A waiting caller (the shutdown save) also lets the previous save's commit finish, so its
	// own save is not refused as "already updating". Nothing new can start while we hold the guard.
	if (waitIfBusy) {
		Time updateWaitStart(Time::MONOTONIC_TIME);

		while (objectUpdateInProgress) {
			if (updateWaitStart.miliDifference(Time::MONOTONIC_TIME) >= WAIT_IF_BUSY_TIMEOUT_MS) {
				error() << "createBackup: timed out after 600 s waiting for the previous save's commit to finish (objectUpdateInProgress); NOT saving";
				saveRequestInProgress.set(false, std::memory_order_release);
				return false;
			}

			Thread::sleep(100);
		}
	}

	try {
		ObjectBrokerDirector::instance()->createBackup(flags);
	} catch (...) {
		saveRequestInProgress.set(false, std::memory_order_release);
		throw;
	}

	saveRequestInProgress.set(false, std::memory_order_release);

	return true;
}

int DOBObjectManager::updatePersistentObject(DistributedObject* object) {
	/*Packet* msg = new UpdatePersistentObjectMessage(object);
	client->send(msg);

	Packet resp;
	client->read(&resp);

	return UpdatePersistentObjectResponseMessage::parseReturnValue(&resp);*/
	return 0;
}

DistributedObjectAdapter* DOBObjectManager::addObject(DistributedObjectStub* object) {
	DistributedObjectServant* servant = object->getServant();

	if (servant == nullptr) {
		// object not local we add it to remote DOB <-> hosts map
		remoteDeployedObjects.add(object->_getObjectID(), object);

		return nullptr;
	}

	Locker _locker(this);

	DistributedObjectClassHelper* helper = servant->_getClassHelper();
	DistributedObjectAdapter* adapter = helper->createAdapter(object);

	//printf( "registering adapter for oid %d", (int)object->_getObjectID());

	return localObjectDirectory.add(object->_getObjectID(), adapter);
}

Reference<DistributedObject*> DOBObjectManager::getObject(uint64 objectID) {
	Reference<DistributedObject*> obj = nullptr;

	ReadLocker _locker(this);

	obj = localObjectDirectory.get(objectID);

	if (obj != nullptr)
		return obj;
	else {
		//get the object from the remote DOB map
		obj = remoteDeployedObjects.get(objectID);
	}

	return obj;
}

DistributedObjectAdapter* DOBObjectManager::getAdapter(uint64 objectID) {
	Locker _locker(this);

	DistributedObjectAdapter* adapter =  localObjectDirectory.getAdapter(objectID);

	return adapter;
}

DistributedObjectAdapter* DOBObjectManager::removeObject(uint64 objectID) {
	Locker _locker(this);

	DistributedObjectAdapter* object = localObjectDirectory.remove(objectID);

	return object;
}

void DOBObjectManager::createObjectID(const String& name, DistributedObjectStub* object) {
	Locker _locker(this);

	uint64 objectid = object->_getObjectID();

	if (objectid == 0) {
		objectid = getNextFreeObjectID();
		object->_setObjectID(objectid);
	}

	//printf("setting new objectid to :%d\n", (int)object->_getObjectID());

	if (name.isEmpty()) {
		/*if (object->_getName().isEmpty())*/ {
			StringBuffer orbname;
			orbname << "_OrbObject" << objectid;

			object->_setName(orbname.toString());
		}
	} else
		object->_setName(name);
}

uint64 DOBObjectManager::getNextFreeObjectID() {
	DistributedObjectBroker* broker = DistributedObjectBroker::instance();

	if (!broker->isRootBroker()) {
		return broker->getNextFreeObjectID();
	}

	uint64 val = nextObjectID.increment();

	return val;
}

int DOBObjectManager::commitUpdatePersistentObjectToDB(DistributedObject* object) {
	totalUpdatedObjects.increment();

	/*if (!((ManagedObject*)object)->isPersistent())
		return 1;*/

	try {
		ManagedObject* managedObject = dynamic_cast<ManagedObject*>(object);

		E3_ASSERT(managedObject);

		ObjectOutputStream* objectData = new ObjectOutputStream(8192 / 2, 0);

		managedObject->writeObject(objectData);

		uint64 oid = object->_getObjectID();
		uint32 lastSaveCRC = managedObject->getLastCRCSave();
		uint32 currentCRC = BaseProtocol::generateCRC(objectData);

		if (lastSaveCRC == currentCRC) {
			static const auto skipSaves = Core::getIntProperty("ObjectManager.dumpModifiedTracesSkipSaves", 0);

			if (dumpLastModifiedTraces && saveCount >= skipSaves) {
				auto trace = managedObject->getLastModifiedTrace();

				if (trace && !DOB::containsIgnoreAddress(*trace)) {
					trace->print();
				}
			}

			object->_setUpdated(false);

			delete objectData;
			return 1;
		}

		DistributedObjectBroker* broker = DistributedObjectBroker::instance();

		if (!broker->isRootBroker()) {
			SendObjectDataMessage message(oid, objectData);

			RemoteObjectBroker* remote = dynamic_cast<RemoteObjectBroker*>(broker->getRootBroker());
			remote->getBrokerClient()->sendAndAcceptReply(&message);

			delete objectData;

			return 1;
		} else {
			ObjectDatabase* database = getTable(oid);

			if (database != nullptr) {
				database->putData(oid, objectData, object);

				managedObject->setLastCRCSave(currentCRC);

				object->_setUpdated(false);

				totalActuallyChangedObjects.increment();

				const static int trackUniqueObjectsSaveDeltas = Core::getIntProperty("ObjectManager.trackUniqueObjectsSaveDeltas", 0);

				if (trackUniqueObjectsSaveDeltas) {
					committedObjects.put(object);
				}
			} else {
				delete objectData;

				error() << "unknown database id of objectID 0x" << hex << oid;
			}
		}
	} catch (...) {
		error("unreported exception caught in ObjectManager::updateToDatabase(SceneObject* object)");

		throw;
	}

	return 0;
}

int DOBObjectManager::commitDestroyObjectToDB(uint64 objectID) {
	if (!DistributedObjectBroker::instance()->isRootBroker())
		return 1;

	ObjectDatabase* table = getTable(objectID);

	if (table != nullptr) {
		table->deleteData(objectID);

		return 0;
	} else {
		error() << "could not delete object id from database table nullptr for id 0x" << hex << objectID;
	}

	return 1;
}

ObjectDatabase* DOBObjectManager::getTable(uint64 objectID) const {
	ObjectDatabase* table = nullptr;
	LocalDatabase* local = nullptr;

	if (objectID != 0) {
		uint16 tableID = (uint16) (objectID >> 48);

		local = databaseManager->getDatabase(tableID);

		if (local == nullptr || !local->isObjectDatabase())
			return nullptr;
		else
			table = static_cast<ObjectDatabase*>(local);
	}

	return table;
}

UpdateModifiedObjectsThread* DOBObjectManager::createUpdateModifiedObjectsThread() {
	int maxCpus = Math::max(1, (int) System::getOnlineProcessors());

	UpdateModifiedObjectsThread* thread = new UpdateModifiedObjectsThread(updateModifiedObjectsThreads.size(),
			this, updateModifiedObjectsThreads.size() % maxCpus);
	thread->start();

	updateModifiedObjectsThreads.add(thread);

	return thread;
}

DOBObjectManager::UpdateCollection DOBObjectManager::collectModifiedObjectsFromThreads(const ArrayList<Pair<Locker*, TaskWorkerThread*>>& lockers, int flags) {
	const static int saveMode = Core::getIntProperty("ObjectManager.saveMode", 0);
	const static int trackUniqueObjectsSaveDeltas = Core::getIntProperty("ObjectManager.trackUniqueObjectsSaveDeltas", 0);

	UpdateCollection collection;

	if (!saveMode) {
		return collection;
	}

	uniqueModifiedObjectValues.clear();
	uniqueDeletedFromDbObjectValues.clear();

	Timer uniqueModsPerf;
	uniqueModsPerf.start();

	const static auto addUniqueObjects = [](auto thread, auto& uniqueMap, auto& uniqueDeleteMap, auto& collection) {
		auto objects = thread->takeModifiedObjects();

		if (objects && trackUniqueObjectsSaveDeltas) {
			for (const auto& val : *objects) {
				uniqueMap.emplace(val);
			}
		}

		auto deleteObjects = thread->takeDeleteFromDatabaseObjects();

		if (deleteObjects && trackUniqueObjectsSaveDeltas) {
			for (const auto& val : *deleteObjects) {
				uniqueDeleteMap.emplace(val);
			}
		}

		if (objects || deleteObjects) {
			collection.emplace(make_pair(objects, deleteObjects));
		}
	};

	auto mainThread = Core::getCoreInstance();

	if (mainThread != nullptr) {
		addUniqueObjects(mainThread, uniqueModifiedObjectValues, uniqueDeletedFromDbObjectValues, collection);
	} else {
		warning("No main core instance found for save event");
	}

	for (const auto& entry : lockers) {
		if (entry.second != nullptr) {
			addUniqueObjects(entry.second, uniqueModifiedObjectValues, uniqueDeletedFromDbObjectValues, collection);
		}
	}

	auto elapsed = uniqueModsPerf.stopMs();

	if (trackUniqueObjectsSaveDeltas) {
		info(true) << "collected " << uniqueModifiedObjectValues.size() <<
			" different modified objects and " << uniqueDeletedFromDbObjectValues.size()
			<< " for db delete from workers in "
			<< elapsed << "ms";
	}

	return collection;
}

void DOBObjectManager::updateModifiedObjectsToDatabase(int flags) {
	info(true) << "starting"
		<< ((flags & SAVE_DELTA) ? " delta" : "")
		<< ((flags & SAVE_FULL) ? " full" : "")
		<< " save of objects to database"
		<< ((flags & SAVE_DEBUG) ? " with debug" : "")
		<< ((flags & SAVE_DUMP) ? " with dump" : "")
		<< ((flags & SAVE_REPORT) ? " with report" : "")
		<< ((flags & SAVE_JSON) ? " with ram json dump" : "");

	// NOT `const static`, for the same reason as the census keys in executeUpdateThreads():
	// a static local latches the boot value, while the `objstats` console command reads these
	// two keys LIVE (ServerCore.cpp) to tell the operator how long the armed census will take
	// to appear. Latched here and live there, a runtime config change makes the console
	// under- or over-promise -- boot saveMode=1/saveDeltas=11 then a runtime saveMode=0 has
	// the console say "~300 s" while this side still waits twelve save intervals. One property
	// lookup per save keeps the two in agreement.
	const int saveMode = Core::getIntProperty("ObjectManager.saveMode", 0);
	const uint32 saveDeltas = Core::getIntProperty("ObjectManager.saveDeltas", 0);

	Vector<DistributedObject*> objectsToUpdate;
	Vector<DistributedObject*> objectsToDelete;

	bool rootBroker = DistributedObjectBroker::instance()->isRootBroker();
	//ObjectDatabaseManager::instance()->checkpoint();

	if (objectUpdateInProgress) {
		error("object manager already updating objects to database... try again later");
		return;
	}

	if (dumpRunning) {
		error() << "dumpRAMtoJSON running, please try again later.";
		return;
	}

	auto objectsToDeleteFromRAM = new Vector<DistributedObject*>();

	Timer stopWaitTimer;
	stopWaitTimer.start();

	UniqueReference<Vector<Pair<Locker*, TaskWorkerThread*>>*> lockers(Core::getTaskManager()->blockTaskManager());

	// Bounded save barrier (TaskManager.saveBlockTimeoutMs > 0): a worker was busy/stuck past the
	// timeout, so the barrier aborted instead of wedging the server. Skip this save cycle and
	// reschedule. objectUpdateInProgress is not yet set here, so there is nothing to clear.
	if (lockers == nullptr) {
		error("updateModifiedObjectsToDatabase: save barrier aborted (a worker did not quiesce in time); skipping this save and rescheduling");

		{
			Locker locker(this);

			if (!periodicSaveStopped && !updateModifiedObjectsTask->isScheduled()) {
				try {
					updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);
				} catch (Exception& e) {
					error() << "updateModifiedObjectsToDatabase: could not reschedule the periodic save: " << e.getMessage();
				}
			}
		}

		return;
	}

	info(true) << "waited for task manager to stop for " << nsToString(stopWaitTimer.stop());

	Locker _locker(this);

	// After the shutdown save nothing may start another save (a periodic run already executing,
	// or a save that waited in the barrier past the shutdown save's bounded waits).
	if (finalSaveDone) {
#ifdef WITH_STM
		TransactionalMemoryManager::instance()->unblockTransactions();
#endif
		Core::getTaskManager()->unblockTaskManager(lockers);

		delete objectsToDeleteFromRAM;

		error() << "updateModifiedObjectsToDatabase: save refused: shutdown save already done";

		return;
	}

	objectUpdateInProgress = true;

	engine::db::berkeley::Transaction* transaction = nullptr;

	// A throw between setting objectUpdateInProgress and startWatch() would leave the flag set
	// forever (only finishObjectUpdate clears it, and only after startWatch): every later save
	// is refused, the periodic save is never re-armed, and the shutdown wait on
	// isObjectUpdateInProgress() never ends. The catch below always releases the save barrier
	// and, if the update workers have not yet been handed the transaction, undoes what this
	// save set up, still under the manager lock; then it rethrows.
	UpdateCollection collection;
	bool taskManagerUnblocked = false;
	bool transactionHandedToWorkers = false;
#ifdef WITH_STM
	bool transactionsUnblocked = false;
#endif

	auto undoFailedSave = [&](const String& what) {
#ifdef WITH_STM
		if (!transactionsUnblocked)
			TransactionalMemoryManager::instance()->unblockTransactions();
#endif

		if (!taskManagerUnblocked)
			Core::getTaskManager()->unblockTaskManager(lockers);

		// Once executeUpdateThreads / executeDeltaUpdateThreads has started, update workers may
		// hold the transaction (setTransaction) and wait for the master commit, then begin child
		// transactions under it in commitLocalTransaction(). Undoing the save then would hand a
		// later save workers that are mid-cycle, and Transaction::abort() deletes the handle they
		// hold. So the flag stays set (no later save starts), and the transaction and
		// objectsToDeleteFromRAM are left alone.
		if (transactionHandedToWorkers) {
			error() << "updateModifiedObjectsToDatabase: save failed after the update workers took it: " << what
				<< "; periodic saving stays stopped until restart (flag left set so no later save reuses those workers)";

			return;
		}

		objectUpdateInProgress = false;

		if (transaction != nullptr) {
			transaction->abort();
			transaction = nullptr;
		}

		// The try cancelled the periodic task before the throw; re-arm it, or a failed save
		// started from elsewhere (e.g. the console) would stop periodic saving for good.
		if (!periodicSaveStopped && !updateModifiedObjectsTask->isScheduled()) {
			try {
				updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);
			} catch (Exception& e) {
				error() << "updateModifiedObjectsToDatabase: could not reschedule the periodic save: " << e.getMessage();
			}
		}

		// startWatch() did not take it: it is the last call in the try, so the catch runs only
		// when it did not complete.
		delete objectsToDeleteFromRAM;
		objectsToDeleteFromRAM = nullptr;

		error() << "updateModifiedObjectsToDatabase: save failed before commit: " << what << "; flag cleared";
	};

	try {
		if (rootBroker) {
			databaseManager->updateLastUsedObjectID(getNextFreeObjectID());

			ObjectDatabaseManager::instance()->commitLocalTransaction();

			fatal(!ObjectDatabaseManager::instance()->failCheck(), "database needs recovery");

			transaction = ObjectDatabaseManager::instance()->startTransaction();
		}

		if (updateModifiedObjectsTask->isScheduled())
			updateModifiedObjectsTask->cancel();

		Timer copy;
		copy.start();

		collection = collectModifiedObjectsFromThreads(*lockers, flags);

		transactionHandedToWorkers = true;

		if (!(flags & SAVE_FULL) && saveMode && (saveDeltaCount++ < saveDeltas)) {
			info("running delta update", true);

			executeDeltaUpdateThreads(collection, transaction, flags);
		} else {
			info("running full update", true);

			executeUpdateThreads(&objectsToUpdate, &objectsToDelete,
                                 objectsToDeleteFromRAM, transaction, flags);

			saveDeltaCount = 0;
		}

#ifdef WITH_STM
		TransactionalMemoryManager::instance()->unblockTransactions();
		transactionsUnblocked = true;
#endif
		auto copyTime = copy.stopMs();

		Core::getTaskManager()->unblockTaskManager(lockers);
		taskManagerUnblocked = true;

		info(true) << "copied objects into ram in "
		       << copyTime << " ms";

		// A failed dump must not fail the save: log it and go on to startWatch().
		if (flags & SAVE_FULL && flags & (SAVE_DUMP | SAVE_JSON)) {
			try {
				Time startTime;
				StringBuffer buf;
				buf << "log/save-dumps";

				File::mkpath(buf.toString());

				buf << "/dump-" << startTime.getTime();

				String baseFilename = buf.toString();

				if (flags & SAVE_DUMP) {
					dumpSnapshot(baseFilename, startTime, &objectsToUpdate, &objectsToDelete, objectsToDeleteFromRAM, flags);
				}

				if (flags & SAVE_JSON) {
					dumpRAMtoJSON(baseFilename, startTime);
				}
			} catch (Exception& e) {
				error() << "updateModifiedObjectsToDatabase: save dump failed: " << e.getMessage() << "; continuing the save";
			} catch (...) {
				error() << "updateModifiedObjectsToDatabase: save dump failed: unknown exception; continuing the save";
			}
		}

		CommitMasterTransactionThread::instance()->startWatch(transaction, &updateModifiedObjectsThreads,
				updateModifiedObjectsThreads.size(), objectsToDeleteFromRAM);
	} catch (Exception& e) {
		undoFailedSave(e.getMessage());

		throw;
	} catch (...) {
		undoFailedSave("unknown exception");

		throw;
	}

#ifndef WITH_STM
	_locker.release();
#endif

	onUpdateModifiedObjectsToDatabase(flags); //this might cause some chars to remain dirty in sql until next save, but we dont care

	//cleanup thread objecuts
	for (auto& entry : collection) {
		auto objectsToUpdate = entry.first;
		auto objectsToDelete = entry.second;

		if (objectsToUpdate) {
			for (auto object : *objectsToUpdate) {
				object->release();
			}

			delete objectsToUpdate;
		}

		if (objectsToDelete) {
			for (auto object : *objectsToDelete) {
				object->release();
			}

			delete objectsToDelete;
		}
	}
}

void DOBObjectManager::dumpSnapshot(const String& baseFilename, Time timestamp,
		ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete,
		ArrayList<DistributedObject* >* objectsToDeleteFromRAM, int flags) {

	StringBuffer details;
	details
		<< " objectsToUpdate = " << commas << objectsToUpdate->size()
		<< "; objectsToDelete = " << objectsToDelete->size()
		<< "; objectsToDeleteFromRAM = " << objectsToDeleteFromRAM->size()
		<< "; flags = " << flags;

	info(true) << "dumpSnapshot:" << details;

	Timer profile;
	profile.start();

	StringBuffer fileName;
	fileName << baseFilename << ".log";
	File dumpFile(fileName.toString());
	FileWriter dumpWriter(&dumpFile, false);

	StringBuffer header;

	header << "# START v1; uptme = " << Logger::getElapsedTime() << "; time = " << timestamp.getMiliTime() << ";" << details << "\n";
	header << "oid\toperation\trefs\tclassName\n";

	dumpWriter << header;

	auto fmtRow = [&](String op, DistributedObject* obj) {
		StringBuffer row;
		row << obj->_getObjectID() << "\t"
			<< op << "\t"
			<< obj->getReferenceCount() << "\t"
			<< TypeInfo<DistributedObject>::getClassName(obj, false)
			<< "\n";

		dumpWriter << row;
	};

	for (auto obj : *objectsToUpdate) {
		fmtRow("Update", obj);
	}

	for (auto obj : *objectsToDelete) {
		fmtRow("Delete", obj);
	}

	for (auto obj : *objectsToDeleteFromRAM) {
		fmtRow("DeleteFromRAM", obj);
	}

	auto elapsedMs = profile.stopMs();

	StringBuffer endLine;
	endLine << "# END elapsedTime = " << msToString(elapsedMs);
	dumpWriter << endLine << "\n";
	dumpWriter.close();

	info(true) << "dumpSnapshot: Dumped to " << fileName << " in " << msToString(elapsedMs);
}

void DOBObjectManager::dumpRAMtoJSON(const String& baseDirname, Time timestamp) {
	if (!dumpRunning.compareAndSet(false, true)) {
		error() << "Previous dump still running, please try again later.";
		return;
	}

	// From here until WaitRAMtoJSON is queued, a throw would leave dumpRunning set forever and
	// every later save would be refused; clear it and rethrow.
	try {
		static int numThreads = Core::getIntProperty("ObjectManager.maxDumpThreads", Math::max(1, (int) System::getOnlineProcessors() / 4 * 3));
		int objCount = localObjectDirectory.getObjectHashTable().size();
		int objsPerTask = objCount / numThreads;

		info(true) << "Dumping " << commas << objCount << " RAM objects to " << baseDirname << "/ using " << numThreads << " threads.";

		static TaskQueue* customQueue = []() { return Core::getTaskManager()->initializeCustomQueue("RAMtoJSON", numThreads); }();

		File::mkpath(baseDirname);

		StringBuffer buf;
		buf << baseDirname << "/ram-dump-" << timestamp.getTime();
		String baseFilename = buf.toString();

		auto iterator = localObjectDirectory.getObjectHashTable().iterator();
		int countQueued = 0;
		int taskNumber = 0;
		Vector<uint64> oidsToDump;

		Timer profileQueue;
		Time now, last_rpt;
		auto startNanos = now.getNanoTime();

		profileQueue.start();

		while (iterator.hasNext()) {
			DistributedObjectAdapter* adapter = iterator.getNextValue();

			DistributedObject* dobObject = adapter->getStub();

			ManagedObject* managedObject = static_cast<ManagedObject*>(dobObject);

			if (managedObject != nullptr) {
				oidsToDump.add(managedObject->_getObjectID());
				++countQueued;
			}

			if (oidsToDump.size() >= objsPerTask) {
				dispatchDumpTask("RAMtoJSON", baseFilename, oidsToDump, ++taskNumber);
				oidsToDump.removeRange(0, oidsToDump.size());
			}

			now.updateToCurrentTime();
			int delta = now.getTime() - last_rpt.getTime();

			if (delta > 5) {
				last_rpt.updateToCurrentTime();
				auto elapsedMs = profileQueue.elapsedToNow() / 1000000;
				auto ps = countQueued / (elapsedMs / 1000.0f);
				info(true) << "Queued " << commas << countQueued << " objects (" << ps << "/s) for dump.";
			}
		}

		if (oidsToDump.size() > 0) {
			dispatchDumpTask("RAMtoJSON", baseFilename, oidsToDump, ++taskNumber);
		}

		auto elapsedMs = profileQueue.stopMs();
		auto ps = elapsedMs > 0 ? countQueued / (elapsedMs / 1000.0f) : countQueued;

		info(true)
			<< "Queued " << commas << countQueued
			<< " objects for JSON dump to " << baseFilename << "/"
			<< " in " << msToString(elapsedMs) << " (" << ps << "/s)";

		Core::getTaskManager()->executeTask([baseFilename, countQueued, startNanos]() {
			// dumpRunning is cleared on every exit from this task, or every later save is refused.
			// A throw is logged here, not rethrown.
			try {
				Logger log;

				log.setLoggingName("RAMtoJSON");
				log.setLogLevel(LogLevel::INFO);
				log.setLogToConsole(true);

				log.info(true) << "Waiting for RAMtoJSON to finish.";
				Core::getTaskManager()->waitForQueueToFinish("RAMtoJSON");

				Time now;
				auto elapsedMs = (now.getNanoTime() - startNanos) / 1000000.0;
				auto ps = elapsedMs > 0 ? countQueued / (elapsedMs / 1000.0f) : countQueued;

				log.info(true)
				    << "RAMtoJSON finished dumping " << commas << countQueued
					<< " objects as JSON to " << baseFilename
					<< " in " << msToString(elapsedMs) << " (" << ps << "/s)";
			} catch (Exception& e) {
				Logger log("RAMtoJSON");
				log.error() << "WaitRAMtoJSON failed: " << e.getMessage() << "; dumpRunning cleared";
			} catch (...) {
				Logger log("RAMtoJSON");
				log.error() << "WaitRAMtoJSON failed: unknown exception; dumpRunning cleared";
			}

			DOBObjectManager::dumpRunning.set(false);
		}, "WaitRAMtoJSON");
	} catch (...) {
		dumpRunning.set(false);

		error() << "dumpRAMtoJSON: failed before the dump was fully queued; dumpRunning cleared";

		throw;
	}
}

void DOBObjectManager::dispatchDumpTask(const String& queueName, const String& baseFilename, Vector<uint64> oidsToDump, int taskNumber) {
	Core::getTaskManager()->executeTask([baseFilename, oidsToDump, taskId=taskNumber]() {
		int jitter = 25 * taskId;
		Thread::sleep(jitter);

		String taskIdStr = (taskId < 10 ? "0" : "") + String::valueOf(taskId);
		Logger log;
		log.setLoggingName("RAMtoJSON-" + taskIdStr);
		log.setLogLevel(LogLevel::INFO);
		log.setLogToConsole(true);

		String jsonFileName;
		StringBuffer buf;
		buf << baseFilename << "-" << taskIdStr << ".json";
		jsonFileName = buf.toString();

		File jsonDumpFile(jsonFileName);
		FileWriter jsonDumpWriter(&jsonDumpFile, false);

		Time last_rpt;
		int countDumped = 0;
		int countSkipped = 0;
		int countException = 0;
		DOBObjectManager* objectManager = DistributedObjectBroker::instance()->getObjectManager();
		Timer profileExport;

		log.debug() << "Dumping " << commas << oidsToDump.size() << " objects to " << jsonFileName;

		profileExport.start();

		for (int i = 0; i < oidsToDump.size(); ++i) {
			try {
				auto oid = oidsToDump.get(i);

				auto adapter = objectManager->getAdapter(oid);

				if (adapter == nullptr) {
					++countSkipped;
					continue;
				}

				auto dobObject = adapter->getStub();

				if (dobObject == nullptr) {
					++countSkipped;
					continue;
				}

				Reference<ManagedObject*> managedObject = static_cast<ManagedObject*>(dobObject);

				if (managedObject == nullptr) {
					++countSkipped;
					continue;
				}

				ReadLocker lock(managedObject);

				nlohmann::json jsonObject;

				jsonObject["_oid"] = oid;
				jsonObject["_refCount"] = managedObject->getReferenceCount();

				managedObject->writeJSON(jsonObject);

				jsonDumpWriter << jsonObject.dump() << "\n";

				++countDumped;
			} catch(...) {
				++countException;
			}

			int delta = last_rpt.miliDifference();

			if (delta >= 5000 + jitter) {
				last_rpt.updateToCurrentTime();
				auto elapsedMs = profileExport.elapsedToNow() / 1000000;
				auto ps = countDumped / (elapsedMs / 1000.0f);
				auto total = oidsToDump.size();
				int percentComplete = (double)(countDumped) / total * 100;
				log.info(true) << "Dumped " << commas << countDumped << " of " << total << " (" << percentComplete << ") objects (" << ps << "/s)";
			}
		}

		jsonDumpWriter.close();

		auto elapsedMs = profileExport.stopMs();
		auto ps = elapsedMs > 0 ? countDumped / (elapsedMs / 1000.0f) : countDumped;

		log.info(true)
			<< "Dumped " << commas << countDumped
			<< " objects to " << jsonFileName
			<< " in " << msToString(elapsedMs) << " (" << ps << "/s)"
			<< "; skipped " << countSkipped;

		if (countException > 0) {
			log.warning() << "Had " << commas << countException << " exception(s) while dumping objects.";
		}

	}, "DumpJSON", queueName);
}

int DOBObjectManager::executeUpdateThreads(ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete,
		ArrayList<DistributedObject* >* objectsToDeleteFromRAM, engine::db::berkeley::Transaction* transaction, int flags) {
	totalUpdatedObjects = 0;
	totalActuallyChangedObjects = 0;
	//committedObjects.removeAll(localObjectDirectory.getSize(), 1000);
	committedObjects.objects.clear();

	int numberOfThreads = 0;

	// NOT `const static`: these are latched-once-per-process if they are, while the `objstats`
	// console command reads the same keys live on every invocation -- so after a runtime
	// `PUT /v1/admin/config/Engine3/ObjectManager/reportTopInRam` (APIProxyConfigManager.cpp,
	// Core::setProperty) the console would arm a census against a value this function cannot
	// see, tell the operator it was armed, and never emit one. Reading them here costs one
	// property lookup per FULL save (i.e. once per save interval) and keeps the two agreeing.
	const int reportTopInRam = Core::getIntProperty("ObjectManager.reportTopInRam", 20);
	const bool alwaysReportTopInRam = Core::getIntProperty("ObjectManager.AlwaysReportTopInRam", 0);

	// Periodic census WITHOUT a manual save. The class tally is built inside the map walk
	// this save is already doing, so the only cost is the walk getting slower: measured
	// 190 ms -> 5.657 s at 1.64M objects. That is why AlwaysReportTopInRam is not simply
	// switched on -- at a 300 s save interval it would add ~5 s of task-manager-stopped
	// time every cycle. Every Nth one amortises it. 0 (default) keeps the old behaviour.
	const int reportEverySaves = Core::getIntProperty("ObjectManager.ReportTopInRamEverySaves", 0);

	// READ the arm here; it is CLEARED only after a census has actually been emitted (below).
	// Consuming it at this point looked safer but silently eats the request in two real
	// configurations, found by both free review lanes independently: reportTopInRam <= 0
	// makes the tally never get BUILT (the nullptr branch below), and an empty tally makes
	// it never get EMITTED -- in both cases the operator was told "ARMED ... grep core3.log"
	// and would get nothing, with no error and no trace. Clearing on emission means the
	// worst case is a duplicate census rather than a lost one.
	const bool armedByRequest = reportInRamNextSave.get();

	// 🔴 Count REPORTING OPPORTUNITIES, not saves. This function runs on FULL saves only;
	// `saveCount` is bumped in finishObjectUpdate() after EVERY save, delta ones included.
	// So with ObjectManager.saveMode set and saveDeltas = D, full saves land exactly on
	// saveCount = D (mod D+1) -- and `saveCount % N == 0` is then solvable only when
	// gcd(D+1, N) == 1. D=11 with N=12 (the pairing that was documented as "hourly") has
	// NO solution at all: the series was silently dead, with no error and no census ever.
	// A counter incremented here has no such interaction, and pre-incrementing means "every
	// Nth" is literally true -- the old form fired on the first full save after boot, when
	// the object map is still filling and the census is not a usable baseline.
	const bool reportThisSave = reportEverySaves > 0 && (++reportSaveCount % reportEverySaves) == 0;

	if (alwaysReportTopInRam || armedByRequest || reportThisSave) {
		flags |= SAVE_REPORT;
	}

	VectorMap<String, int> inRamClassCount;
	inRamClassCount.setNullValue(0);

	if ((flags & SAVE_REPORT) && reportTopInRam > 0) {
		numberOfThreads = runObjectsMarkedForUpdate(transaction, objectsToUpdate, *objectsToDelete, *objectsToDeleteFromRAM, &inRamClassCount, flags);
	} else {
		numberOfThreads = runObjectsMarkedForUpdate(transaction, objectsToUpdate, *objectsToDelete, *objectsToDeleteFromRAM, nullptr, flags);
	}

	for (auto thread : updateModifiedObjectsThreads) {
		thread->signalCopyFinished();

		thread->waitFinishedWork();
	}

	if (inRamClassCount.size() > 0) {
		VectorMap<int, String> orderedMap(inRamClassCount.size(), 0);
		orderedMap.setAllowDuplicateInsertPlan();

		int max = 0;
		int total = 0;
		for (int i = 0; i < inRamClassCount.size(); ++i) {
			const String& name = inRamClassCount.elementAt(i).getKey();
			int val = inRamClassCount.elementAt(i).getValue();

			if (name.beginsWith("is")) {
				continue;
			}

			if (val > max) {
				max = val;
			}

			total += val;

			orderedMap.put(val, name);
		}

		auto TotalIsPersistent = inRamClassCount.get("isPersistent");
		auto TotalIsNotPersistent = inRamClassCount.get("isNotPersistent");
		int percentPersistent = (double)(TotalIsPersistent) / total * 100;
		int percentNotPersistent = (double)TotalIsNotPersistent / total * 100;

		// warning(), not info(true): forcedLog only forces the CONSOLE print -- the file
		// still goes through the level filter, and INFO(4) is above our LogFileLevel(3) on
		// both TC and live, so every census ever taken existed only in screen scrollback
		// and had to be scraped before it rolled off. WARNING(2) passes the filter, which
		// is what makes this a series in core3.log instead of a screenshot. (MrO 2026-08-29:
		// "we should have a console command or something that outputs to core3.log".)
		warning() << "InRamObjects:" << commas
			<< " total=" << total
			<< "; isPersistent=" << TotalIsPersistent << " (" << percentPersistent << "%)"
			<< "; isNotPersistent=" << TotalIsNotPersistent << " (" << percentNotPersistent << "%)"
			;

		warning() << "Top " << reportTopInRam << " objects in RAM:";

		auto valWidth = String::withCommas(max).length();

		for (int i = orderedMap.size() - 1, topN = 1;i >= 0 && topN <= reportTopInRam; --i, ++topN) {
			const String& name = orderedMap.elementAt(i).getValue();
			String valCommas = String::withCommas(orderedMap.elementAt(i).getKey());

			std::ostringstream row;
			row << " "
				<< std::setfill(' ')
				<< std::setw(2) << topN << ")  "
				<< std::setw(valWidth) << valCommas.toCharArray() << "  "
				<< name.toCharArray();

			warning() << row.str();
		}

		// The request is satisfied only now, with the rows actually written. See the note at
		// the read above: clearing at decision time loses the census whenever it turns out
		// not to be emittable.
		reportInRamNextSave.set(false);
	}

	return numberOfThreads;
}

int DOBObjectManager::executeDeltaUpdateThreads(UpdateCollection& updateObjects, engine::db::berkeley::Transaction* transaction, int flags) {
	totalUpdatedObjects = 0;
	totalActuallyChangedObjects = 0;
	committedObjects.objects.clear();

	int currentThread = 0;
	int objectsToUpdateCount = 0;
	int count = 0;

	for (auto& entry : updateObjects) {
		auto updateObjects = entry.first;
		auto deleteObjects = entry.second;

		int lastThreadCount = 0;
		int objectsToUpdateCount = updateObjects ? updateObjects->size() : 0;

		dispatchUpdateModifiedObjectsThread(currentThread, lastThreadCount,
				objectsToUpdateCount, transaction, updateObjects, deleteObjects, flags);

		++count;
	}

	for (auto thread : updateModifiedObjectsThreads) {
		thread->signalCopyFinished();

		Thread::yield();

		thread->waitFinishedWork();
	}

	return count;
}

void DOBObjectManager::dispatchUpdateModifiedObjectsThread(int& currentThread, int& lastThreadCount,
		int& objectsToUpdateCount, engine::db::berkeley::Transaction* transaction,
		ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>* objectsToDelete, int flags) {
	int threadIndex = currentThread++;

	UpdateModifiedObjectsThread* thread = nullptr;

	if (threadIndex >= DOB::MAX_UPDATE_THREADS) {
		threadIndex = threadIndex % updateModifiedObjectsThreads.size();
	} else if (updateModifiedObjectsThreads.size() <= threadIndex) {
		createUpdateModifiedObjectsThread();
	}

	thread = updateModifiedObjectsThreads.get(threadIndex);

	thread->waitFinishedWork();

	thread->setObjectsToUpdateVector(objectsToUpdate);
	thread->setStartOffset(lastThreadCount);
	thread->setEndOffset(lastThreadCount + objectsToUpdateCount);
	thread->setTransaction(transaction);
	thread->setObjectsToDeleteVector(objectsToDelete);

	thread->signalActivity();

	Thread::yield();

	lastThreadCount += objectsToUpdateCount;
	objectsToUpdateCount = 0;
}

void DOBObjectManager::SynchronizedCommittedObjects::put(DistributedObject* obj) {
	Locker locker(&mutex);

	objects.emplace(obj);
}

int DOBObjectManager::runObjectsMarkedForUpdate(engine::db::berkeley::Transaction* transaction,
		ArrayList<DistributedObject*>* objectsToUpdate, ArrayList<DistributedObject*>& objectsToDelete,
		ArrayList<DistributedObject* >& objectsToDeleteFromRAM, VectorMap<String, int>* inRamClassCount, int flags) {

	objectsToUpdate->removeAll(localObjectDirectory.getSize(), 1); //need to make sure no reallocs happen or threads will read garbage data
	objectsToDelete.removeAll(100000, 0);

	auto iterator = localObjectDirectory.getObjectHashTable().iterator();
	int objectsToUpdateCount = 0;
	int currentThread = 0;
	int lastThreadCount = 0;

	Timer profile;
	profile.start();

	while (iterator.hasNext()) {
		DistributedObjectAdapter* adapter = iterator.getNextValue();

		DistributedObject* dobObject = adapter->getStub();

		if (dobObject->getReferenceCount() == 2) // 2 is the lowest count now
			objectsToDeleteFromRAM.emplace(dobObject);
		else if (inRamClassCount != nullptr) {
			StringBuffer buf;

			if (dobObject->isPersistent()) {
				inRamClassCount->put("isPersistent", inRamClassCount->get("isPersistent") + 1);
				buf << "Persistent ";
			} else {
				inRamClassCount->put("isNotPersistent", inRamClassCount->get("isNotPersistent") + 1);
				buf << "Non-persistent ";
			}

			std::string className = TypeInfo<DistributedObject>::getClassName(dobObject, false);

			int pos = 0;
			for (int stop = 2; stop > 0 && (pos = className.rfind("::", pos - 1)) != std::string::npos;) {
				if (className[pos] == ':') {
					--stop;
				}
			}

			buf << className.substr(pos + 2);

			auto reportKey = buf.toString();

			inRamClassCount->put(reportKey, inRamClassCount->get(reportKey) + 1);
		}

		ManagedObject* managedObject = static_cast<ManagedObject*>(dobObject);

		if (dobObject->_isMarkedForDeletion()) {
			objectsToDelete.emplace(dobObject);
		} else if (dobObject->_isUpdated() && managedObject->isPersistent()) {
			objectsToUpdate->emplace(dobObject);

			objectsToUpdateCount++;
		}

		if (objectsToUpdateCount >= DOB::MAXOBJECTSTOUPDATEPERTHREAD) {
			dispatchUpdateModifiedObjectsThread(currentThread, lastThreadCount, objectsToUpdateCount, transaction, objectsToUpdate,
					nullptr, flags);
		}
	}

	if (objectsToUpdateCount || objectsToDelete.size()) {
		dispatchUpdateModifiedObjectsThread(currentThread, lastThreadCount, objectsToUpdateCount, transaction, objectsToUpdate,
				&objectsToDelete, flags);
	}

	auto elapsed = profile.stopMs();

	info(true) << "launched " << currentThread << " workers and marked " << commas << objectsToUpdate->size() << " objects to update and "
			<< objectsToDelete.size() << " for deletion in " << msToString(elapsed) << " from " << localObjectDirectory.getObjectHashTable().size() << " total objects";

	return currentThread;
}

void DOBObjectManager::checkCommittedObjects() {
	const static int trackUniqueObjectsSaveDeltas = Core::getIntProperty("ObjectManager.trackUniqueObjectsSaveDeltas", 0);

	if (!trackUniqueObjectsSaveDeltas) {
		return;
	}

	Locker locker(this);

	Timer perf;
	perf.start();

	int i = 0;

	for (auto obj : committedObjects.objects) {
		++i;

		if (uniqueModifiedObjectValues.find(obj) == uniqueModifiedObjectValues.end()) {
			auto managed = reinterpret_cast<ManagedObject*>(obj);
			//auto impl = static_cast<ManagedObjectImplementation*>(managed->_getImplementationForRead());

			warning() << "missing object in thread local modified objects list 0x"
					<< hex << managed->_getObjectID() << dec << " " << managed->_getName()
					<< " with " << managed->getReferenceCount() << " references left";

			nlohmann::json jsonObject;
			managed->writeJSON(jsonObject);

			warning(jsonObject.dump().c_str());
		}
	}

	auto elapsedMs = perf.stopMs();

	if (i > 0) {
		info(true) << "checked " << i << " committed objects vs modified objects in "
				<< elapsedMs << " ms";
	}
}

void DOBObjectManager::finishObjectUpdate() {
	{
		Locker _locker(this);

		objectUpdateInProgress = false;

		if (!periodicSaveStopped && !updateModifiedObjectsTask->isScheduled()) {
			try {
				updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);
			} catch (Exception& e) {
				error() << "finishObjectUpdate: could not reschedule the periodic save: " << e.getMessage();
			}
		}

		info(true) << "marked updated objects: " << commas << totalUpdatedObjects
				<< " committed objects: " << totalActuallyChangedObjects;

		saveCount++;
	}

	// Called only AFTER the manager lock is released: finishBackup() takes the
	// ObjectBrokerDirector lock (ObjectBrokerDirector::handleStateUpdate), and the save path
	// takes director -> manager (updateModifiedObjectsToDatabase). Holding the manager lock
	// here would take them manager -> director, the reverse order, and could deadlock.
	// CommitMasterTransactionThread::run() also calls this with blockMutex released, for the
	// same reason: a save holds the director lock and then takes blockMutex in startWatch().
	ObjectBrokerAgent::instance()->finishBackup();
}

void DOBObjectManager::scheduleUpdateToDatabase() {
	Locker locker(this);

	periodicSaveStopped = false;

	if (!updateModifiedObjectsTask->isScheduled()) {
		try {
			updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);
		} catch (Exception& e) {
			error() << "scheduleUpdateToDatabase: could not schedule the periodic save: " << e.getMessage();
		}
	}
}

void DOBObjectManager::cancelUpdateModifiedObjectsTask() {
	Locker locker(this);

	periodicSaveStopped = true;

	if (updateModifiedObjectsTask->isScheduled())
		updateModifiedObjectsTask->cancel();
}

void DOBObjectManager::ensurePeriodicSaveScheduled() {
	Locker locker(this);

	// A save in progress re-arms from finishObjectUpdate when its commit ends; a stopped periodic save stays stopped.
	if (objectUpdateInProgress || periodicSaveStopped || updateModifiedObjectsTask == nullptr || updateModifiedObjectsTask->isScheduled())
		return;

	try {
		updateModifiedObjectsTask->schedule(UPDATETODATABASETIME);
		warning() << "periodic save was not re-armed by the last save attempt; re-armed (next in " << UPDATETODATABASETIME / 1000 << " s)";
	} catch (Exception& e) {
		error() << "ensurePeriodicSaveScheduled: could not reschedule the periodic save: " << e.getMessage();
	}
}

bool DOBObjectManager::isPeriodicSaveStopped() {
	Locker locker(this);

	return periodicSaveStopped;
}

void DOBObjectManager::refuseFurtherSaves() {
	Locker locker(this);

	finalSaveDone = true;

	info(true) << "further saves refused (shutdown)";
}

Reference<DistributedObjectStub*> DOBObjectManager::loadPersistentObject(uint64 objid) {
	Reference<DistributedObjectStub*> obj;

	return obj;
}

#endif /* DOBOBJECTMANAGER_CPP_ */
