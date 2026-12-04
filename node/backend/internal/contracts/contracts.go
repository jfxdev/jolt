package contracts

import (
	"context"
	"time"

	"github.com/jfxdev/jolt/backend/internal/entities"
)

type ConfigurationReader interface {
	ListMounts(context.Context) ([]entities.Mount, error)
	GetMount(context.Context, string) (entities.Mount, error)
	ListTransferGrants(context.Context) ([]entities.TransferPathGrant, error)
	GetTransferGrant(context.Context, string) (entities.TransferPathGrant, error)
}

type ConfigurationWriter interface {
	UpsertMount(context.Context, entities.Mount) error
	DeleteMount(context.Context, string) error
}

type TokenStore interface {
	GetOperationalTokenState(context.Context) (entities.OperationalTokenState, error)
	StageOperationalToken(context.Context, string, string, time.Time) error
	CommitOperationalToken(context.Context, string, string, time.Time) error
}

type JobStore interface {
	CreateJob(context.Context, entities.Job, string) (entities.Job, bool, error)
	CreateJobWithItems(context.Context, entities.Job, []entities.JobItem, string) (entities.Job, bool, error)
	CreateJobWithItemsHashed(context.Context, entities.Job, []entities.JobItem, string, string) (entities.Job, bool, error)
	FindJobByIdempotency(context.Context, string) (entities.Job, string, bool, error)
	UpdateJob(context.Context, entities.Job) error
	UpdateJobWithEvent(context.Context, entities.Job, entities.JobEvent) error
	ListJobs(context.Context, int) ([]entities.Job, error)
	ListJobObservations(context.Context, string, string, time.Time, int) ([]entities.Job, string, error)
	ListJobsByPeer(context.Context, string) ([]entities.Job, error)
	GetJob(context.Context, string) (entities.Job, error)
	ClaimNextJob(context.Context, time.Time) (entities.Job, error)
	RecoverRunningJobs(context.Context, time.Time) ([]entities.Job, error)
	WakeWaitingPeerJobs(context.Context, string, time.Time) ([]entities.Job, error)
	WakeWaitingMountJobs(context.Context, string, time.Time) ([]entities.Job, error)
	RecordJobEvent(context.Context, entities.JobEvent) (entities.JobEvent, error)
	ListJobEvents(context.Context, int64, string, int) ([]entities.JobEvent, error)
	ReplaceJobItems(context.Context, string, []entities.JobItem) error
	ListJobItems(context.Context, string) ([]entities.JobItem, error)
	ListJobItemsPage(context.Context, string, int, int) ([]entities.JobItem, int, error)
	JobSummary(context.Context) (entities.JobSummary, error)
	UpdateJobItem(context.Context, entities.JobItem) error
}

type TrustStore interface {
	CreatePairingInvite(context.Context, entities.PairingInvite, string) error
	ListPairingInvites(context.Context) ([]entities.PairingInvite, error)
	GetPairingInvite(context.Context, string) (entities.PairingInvite, error)
	RevokePairingInvite(context.Context, string, time.Time) error
	CreatePairingRequest(context.Context, entities.PairingRequest, string) error
	ListPairingRequests(context.Context) ([]entities.PairingRequest, error)
	GetPairingRequest(context.Context, string) (entities.PairingRequest, error)
	ApprovePairingInvite(context.Context, string, string, entities.Peer, time.Time) error
	ResolvePairingRequest(context.Context, string, string, *entities.Peer, time.Time) error
	ListPeers(context.Context) ([]entities.Peer, error)
	GetPeer(context.Context, string) (entities.Peer, error)
	UpdatePeerHealth(context.Context, string, string, *time.Time, int) error
	UpdatePeerEndpoints(context.Context, string, string, string, string) error
	RecoverPeerIdentity(context.Context, string, string, string) error
	ApplyPeerIdentityHandover(context.Context, string, int, string, int, string, string) error
	ConfirmPeerIdentityHandover(context.Context, string, int, string) error
	RevokePeer(context.Context, string, string, time.Time) error
}

type GrantWriter interface {
	CreateTransferGrant(context.Context, entities.TransferPathGrant) error
	UpdateTransferGrant(context.Context, entities.TransferPathGrant) error
	DeleteTransferGrant(context.Context, string, string, time.Time) error
}

type UploadStore interface {
	CreateUploadSession(context.Context, entities.UploadSession) error
	GetUploadSession(context.Context, string) (entities.UploadSession, error)
	UpdateUploadSession(context.Context, entities.UploadSession) error
	ReauthorizeUploadSession(context.Context, string, string, string, string) error
	ListUploadSessions(context.Context, string) ([]entities.UploadSession, error)
	TouchUploadSession(context.Context, string, time.Time, time.Time) error
	DeleteUploadSession(context.Context, string) error
	ExpiredUploadSessions(context.Context, time.Time) ([]entities.UploadSession, error)
}

// TrashStore keeps the record of each entry a mount's trash holds. A record
// is written before the entry moves and removed only after it is gone, so a
// crash between the two steps can always be reconciled.
type TrashStore interface {
	PutTrashItem(context.Context, entities.TrashItem) error
	GetTrashItem(context.Context, string) (entities.TrashItem, error)
	ListTrashItems(context.Context, string) ([]entities.TrashItem, error)
	AllTrashItems(context.Context) ([]entities.TrashItem, error)
	DeleteTrashItem(context.Context, string) error
}

type Store interface {
	Close() error
	ConfigurationReader
	ConfigurationWriter
	TokenStore
	JobStore
	TrustStore
	GrantWriter
	UploadStore
	TrashStore
}
