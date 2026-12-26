package authz

import "context"

// SharingReads returns an engine that answers like e but reads the subjects of
// each (project, tenant, object, relation) from the store at most once, however
// many of its checks need them. It is for checks answered together: they mostly
// ask about different users of the same objects, and so walk the same relations.
// Its answers are as old as its first read of each relation, so make one per
// request and let it go with the request. It is not safe for concurrent use.
//
// The read budget is unchanged: a check is charged for every relation it walks,
// shared or not, so what one check may cost does not depend on its siblings.
func (e *Engine) SharingReads() *Engine {
	sharing := *e
	sharing.reader = &sharedReader{TupleReader: e.reader, subjects: map[subjectsOf][]Subject{}}
	return &sharing
}

type subjectsOf struct{ projectID, tenantID, namespace, objectID, relation string }

type sharedReader struct {
	TupleReader
	subjects map[subjectsOf][]Subject
}

func (r *sharedReader) ListSubjects(ctx context.Context, projectID, tenantID, namespace, objectID, relation string) ([]Subject, error) {
	of := subjectsOf{projectID, tenantID, namespace, objectID, relation}
	if subjects, ok := r.subjects[of]; ok {
		return subjects, nil
	}
	subjects, err := r.TupleReader.ListSubjects(ctx, projectID, tenantID, namespace, objectID, relation)
	if err != nil {
		return nil, err
	}
	r.subjects[of] = subjects
	return subjects, nil
}

// ListObjectIDs keeps the store's ObjectLister capability, which the embedded
// interface would hide.
func (r *sharedReader) ListObjectIDs(ctx context.Context, projectID, tenantID, namespace string) ([]string, error) {
	lister, ok := r.TupleReader.(ObjectLister)
	if !ok {
		return nil, errListObjectsUnsupported
	}
	return lister.ListObjectIDs(ctx, projectID, tenantID, namespace)
}
